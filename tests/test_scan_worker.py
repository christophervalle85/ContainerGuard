import signal
import sys
from uuid import uuid4

import pytest
from rq import Worker

from app.jobs import health, worker
from tests.interrupted_jobs import lose_the_worker_record
from tests.queue_support import isolated_scan_queue


@pytest.fixture
def scan_worker():
    with isolated_scan_queue() as (queue, _):
        scan_worker = worker.ScanWorker(
            [queue],
            name=f"scan_worker_test_{uuid4().hex}",
            connection=queue.connection,
            worker_ttl=90,
        )
        scan_worker.register_birth()
        scan_worker.set_state("idle")
        try:
            yield scan_worker
        finally:
            scan_worker.register_death()
            queue.connection.delete(scan_worker.key)


def forget(scan_worker):
    """Remove what Redis drops when a worker stops checking in for a while."""
    connection = scan_worker.connection
    connection.delete(scan_worker.key)
    connection.srem("rq:workers", scan_worker.key)
    connection.srem(f"rq:workers:{scan_worker.queue_names()[0]}", scan_worker.key)
    assert not health.worker_is_healthy(connection, scan_worker.name)


@pytest.mark.parametrize("state", ["idle", "busy"])
@pytest.mark.parametrize("inside_pipeline", [False, True])
def test_the_next_check_in_restores_an_expired_worker(
    scan_worker, state, inside_pipeline
):
    connection = scan_worker.connection
    scan_worker.set_state(state)
    before = connection.hgetall(scan_worker.key)
    forget(scan_worker)

    if inside_pipeline:
        with connection.pipeline() as pipeline:
            scan_worker.heartbeat(90, pipeline)
            pipeline.execute()
    else:
        scan_worker.heartbeat()

    assert health.worker_is_healthy(connection, scan_worker.name)
    after = connection.hgetall(scan_worker.key)
    before.pop(b"last_heartbeat"), after.pop(b"last_heartbeat")
    assert after == before
    # Manual recovery uses this list to refuse while a worker may be scanning.
    registered = Worker.all(connection=connection, queue=scan_worker.queues[0])
    assert [found.name for found in registered] == [scan_worker.name]


def test_a_restored_worker_still_expires_when_it_stops_checking_in(scan_worker):
    forget(scan_worker)
    scan_worker.heartbeat()
    assert 0 < scan_worker.connection.ttl(scan_worker.key) <= 150


def test_a_check_in_restores_the_record_while_a_scan_is_running():
    name = f"scan_worker_test_{uuid4().hex}"
    with isolated_scan_queue() as (queue, _):
        job = queue.enqueue(lose_the_worker_record, name)
        worker.ScanWorker(
            [queue], name=name, connection=queue.connection, job_monitoring_interval=1
        ).work(burst=True)
        assert job.return_value(refresh=True) is True


def test_only_programs_started_by_the_finished_job_are_stopped(monkeypatch, tmp_path):
    for pid, environment in {
        "11": b"PATH=/bin\0RQ_EXECUTION_ID=finished\0",
        "12": b"PATH=/bin\0RQ_EXECUTION_ID=finished-too\0",
        "13": b"PATH=/bin\0",
        "self": b"RQ_EXECUTION_ID=finished\0",
    }.items():
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "environ").write_bytes(environment)
    (tmp_path / "14").mkdir()  # Ended while the list was being read.
    stopped = []
    monkeypatch.setattr(worker, "PROCESSES", tmp_path)
    monkeypatch.setattr(worker.os, "kill", lambda *call: stopped.append(call))
    worker.stop_leftover_processes("finished")
    assert stopped == [(11, signal.SIGKILL)]


def test_the_worker_command_uses_the_scan_worker(monkeypatch):
    started = []
    with isolated_scan_queue() as (queue, _):
        monkeypatch.setattr(sys, "argv", ["worker", "--burst"])
        monkeypatch.setattr(worker, "configure_logging", lambda: None)
        monkeypatch.setattr(worker, "get_redis_connection", lambda: queue.connection)
        monkeypatch.setattr(worker, "get_scan_queue", lambda connection: queue)
        monkeypatch.setattr(
            worker.ScanWorker, "work", lambda self, **options: started.append(options)
        )
        worker.main()
    assert started == [{"burst": True, "with_scheduler": True}]
