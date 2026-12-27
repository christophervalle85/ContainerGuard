import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread
from uuid import UUID, uuid4

import pytest
from rq import Retry, SimpleWorker
from rq.command import send_stop_job_command
from rq.job import JobStatus
from rq.utils import now
from rq.worker import worker_classes
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.api.schemas import ScanSubmission
from app.jobs import tasks, worker
from app.persistence import repository
from app.persistence.models import Scan
from app.registries import docker_hub
from app.scanning import workflow
from tests import interrupted_jobs
from tests.database_support import isolated_repository_engine
from tests.interrupted_jobs import finish
from tests.queue_support import isolated_scan_queue

SUBMISSION = ScanSubmission(image_reference="docker.io/library/alpine:3.20")
ANY_TIME = {
    "job_started": datetime.min.replace(tzinfo=UTC),
    "job_ended": datetime.max.replace(tzinfo=UTC),
    "will_retry": False,
}


@pytest.fixture
def engine(monkeypatch):
    with isolated_repository_engine() as engine:
        monkeypatch.setattr(tasks, "get_engine", lambda: engine)
        yield engine


def saved_scan(engine, scan_id: UUID) -> Scan:
    with Session(engine) as session:
        return session.get(Scan, scan_id)


@pytest.mark.parametrize("retries", [0, 2])
def test_a_scan_cut_off_by_the_job_time_limit_is_saved_as_failed(
    monkeypatch, engine, retries
):
    attempts = []

    def hang(submission):
        attempts.append(submission)
        docker_hub._finish_within(20, lambda: time.sleep(20))

    monkeypatch.setattr(workflow, "collect_trivy_result", hang)
    with Session(engine) as session:
        scan_id = repository.create_queued_trivy_scan(session, SUBMISSION)
    with isolated_scan_queue() as (queue, _):
        queue.enqueue(
            tasks.run_scan,
            str(scan_id),
            job_id=str(scan_id),
            job_timeout=1,
            retry=Retry(max=retries) if retries else None,
        )
        SimpleWorker([queue], connection=queue.connection).work(burst=True)

    scan = saved_scan(engine, scan_id)
    assert scan.status == "failed"
    assert scan.completed_at is not None
    assert scan.error_details.startswith("scanner_timeout: ")
    assert len(attempts) == 1


def test_an_unexpected_error_during_a_scan_is_saved_as_an_interruption(
    monkeypatch, engine
):
    def fail(submission):
        raise RuntimeError("sentinel_internal_detail")

    monkeypatch.setattr(workflow, "collect_trivy_result", fail)
    with Session(engine) as session:
        scan_id = repository.create_queued_trivy_scan(session, SUBMISSION)

    with pytest.raises(RuntimeError, match="Scan job interrupted"):
        tasks.run_scan(str(scan_id))

    scan = saved_scan(engine, scan_id)
    assert scan.status == "failed"
    assert scan.error_details == "scan_interrupted: Scan was stopped before it finished"


def run_in_a_separate_process(function, *args, retries=None, **worker_options):
    with isolated_scan_queue() as (queue, _):
        job = queue.enqueue(
            function,
            args=args,
            job_timeout=20,
            retry=Retry(max=retries) if retries else None,
        )
        worker.ScanWorker([queue], connection=queue.connection, **worker_options).work(
            burst=True, max_jobs=1
        )
        return job.get_status(refresh=True).value


@pytest.fixture
def queued_scan(engine):
    with Session(engine) as session:
        return repository.create_queued_trivy_scan(session, SUBMISSION)


@pytest.fixture
def started_by_the_job(monkeypatch, engine, queued_scan):
    """Mark the scan as running once the job's process exists, as the real job does."""
    watch = worker_classes.SpawnWorker.monitor_work_horse

    def claim_then_watch(self, job, queue):
        with Session(engine) as session:
            assert repository.claim_queued_trivy_scan(session, queued_scan)
        watch(self, job, queue)

    monkeypatch.setattr(
        worker_classes.SpawnWorker, "monitor_work_horse", claim_then_watch
    )
    return queued_scan


@pytest.mark.parametrize("job", [interrupted_jobs.die_without_reporting, finish])
@pytest.mark.parametrize("retries", [None, 1])
def test_a_scan_whose_process_ends_without_an_outcome_is_saved_as_failed(
    engine, started_by_the_job, job, retries
):
    run_in_a_separate_process(job, str(started_by_the_job), retries=retries)
    scan = saved_scan(engine, started_by_the_job)
    assert scan.status == "failed"
    assert scan.error_details.startswith("scan_interrupted: ")


@pytest.mark.parametrize("job", [interrupted_jobs.die_without_reporting, finish])
def test_a_scan_that_another_job_started_is_left_running(engine, job):
    with Session(engine) as session:
        scan_id = repository.start_trivy_scan(session, SUBMISSION)
    run_in_a_separate_process(job, str(scan_id))
    assert saved_scan(engine, scan_id).status == "running"


@pytest.mark.parametrize("retries, expected", [(None, "failed"), (1, "queued")])
def test_a_process_killed_before_the_scan_starts_leaves_it_for_the_next_attempt(
    engine, queued_scan, retries, expected
):
    run_in_a_separate_process(
        interrupted_jobs.die_without_reporting, str(queued_scan), retries=retries
    )
    assert saved_scan(engine, queued_scan).status == expected


def test_a_scan_that_was_running_during_a_long_sleep_is_saved_as_failed(
    monkeypatch, engine, started_by_the_job
):
    with isolated_scan_queue() as (queue, _):
        connection = queue.connection
        key = interrupted_jobs.running_key(started_by_the_job)
        monkeypatch.setattr(
            worker_classes,
            "now",
            lambda: now() + timedelta(hours=1 if connection.exists(key) else 0),
        )
        started = time.monotonic()
        run_in_a_separate_process(
            interrupted_jobs.hang, str(started_by_the_job), job_monitoring_interval=1
        )
    assert time.monotonic() - started < 15
    scan = saved_scan(engine, started_by_the_job)
    assert scan.error_details.startswith("scan_interrupted: ")


def test_a_job_stopped_before_its_scan_starts_does_not_leave_it_waiting(
    engine, queued_scan
):
    with isolated_scan_queue() as (queue, _):
        job = queue.enqueue(
            interrupted_jobs.hang, str(queued_scan), retry=Retry(max=1), job_timeout=20
        )

        def stop_once_running():
            key = interrupted_jobs.running_key(queued_scan)
            while not queue.connection.exists(key):
                time.sleep(0.1)
            send_stop_job_command(queue.connection, job.id)

        Thread(target=stop_once_running, daemon=True).start()
        worker.ScanWorker([queue], connection=queue.connection).work(burst=True)
        assert job.get_status(refresh=True) == JobStatus.STOPPED
    assert saved_scan(engine, queued_scan).status == "failed"


@pytest.mark.skipif(sys.platform != "linux", reason="Processes are listed in /proc")
def test_a_program_left_behind_by_a_killed_scan_is_stopped(
    engine, queued_scan, tmp_path
):
    pid_path = tmp_path / "pid"
    run_in_a_separate_process(
        interrupted_jobs.die_and_leave_a_program_running,
        str(queued_scan),
        str(pid_path),
    )
    process = Path("/proc") / pid_path.read_text()
    deadline = time.monotonic() + 5
    while process.exists() and time.monotonic() < deadline:
        # A stopped program can stay listed until its new parent collects it.
        if process.joinpath("stat").read_text().rpartition(")")[2].split()[0] == "Z":
            break
        time.sleep(0.05)
    else:
        assert not process.exists()


def test_a_job_without_a_scan_id_does_not_stop_the_worker():
    assert run_in_a_separate_process(finish, "not-a-scan-id") == "finished"


def test_a_database_failure_while_saving_an_interruption_is_only_logged(
    monkeypatch, caplog
):
    def unavailable():
        raise OperationalError("sentinel_statement", {}, Exception("sentinel_password"))

    monkeypatch.setattr(tasks, "get_engine", unavailable)
    tasks.logger.addHandler(caplog.handler)
    try:
        tasks.save_interruption(uuid4(), "scan_interrupted", **ANY_TIME)
    finally:
        tasks.logger.removeHandler(caplog.handler)
    assert "scan_interruption_not_saved" in caplog.text
    assert "sentinel" not in caplog.text


@pytest.mark.parametrize("status", ["completed", "failed"])
@pytest.mark.parametrize("will_retry", [True, False])
def test_an_interruption_never_replaces_a_saved_outcome(engine, status, will_retry):
    with Session(engine) as session:
        scan_id = repository.start_trivy_scan(session, SUBMISSION)
        with session.begin():
            scan = session.get(Scan, scan_id)
            scan.status = status
            scan.error_details = "existing details"
        assert not repository.fail_interrupted_scan(
            session,
            scan_id,
            "scan_interrupted",
            **{**ANY_TIME, "will_retry": will_retry},
        )
    scan = saved_scan(engine, scan_id)
    assert (scan.status, scan.error_details) == (status, "existing details")


def test_an_interruption_ignores_unknown_scans_and_rejects_unknown_codes(engine):
    with Session(engine) as session:
        assert not repository.fail_interrupted_scan(
            session, uuid4(), "scan_interrupted", **ANY_TIME
        )
        with pytest.raises(ValueError, match="Unknown scan error code"):
            repository.fail_interrupted_scan(
                session, uuid4(), "something_new", **ANY_TIME
            )


@pytest.mark.parametrize(
    "started, ended, expected",
    [(-1, 1, "failed"), (1, 2, "running"), (-2, -1, "running")],
)
def test_only_the_job_that_started_a_scan_can_end_it(engine, started, ended, expected):
    with Session(engine) as session:
        scan_id = repository.start_trivy_scan(session, SUBMISSION)
        with session.begin():
            claimed = session.get(Scan, scan_id).started_at
        repository.fail_interrupted_scan(
            session,
            scan_id,
            "scan_interrupted",
            job_started=claimed + timedelta(seconds=started),
            job_ended=claimed + timedelta(seconds=ended),
            will_retry=False,
        )
    assert saved_scan(engine, scan_id).status == expected
