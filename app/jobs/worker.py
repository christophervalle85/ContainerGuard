"""Run the background scan worker using the application's Redis settings."""

import argparse
import logging
import os
import signal
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from redis.client import Pipeline
from rq import Queue, SpawnWorker
from rq.job import Job, JobStatus
from rq.worker_registration import register

from app.jobs.connection import get_redis_connection, get_scan_queue
from app.jobs.tasks import save_interruption
from app.logging_config import configure_logging
from app.persistence.admission import get_max_active_scans

logger = logging.getLogger(__name__)
PROCESSES = Path("/proc")


class ScanWorker(SpawnWorker):
    """A worker that stays registered after its Redis record has expired.

    The record expires when check-ins stop for a while, such as when a laptop sleeps.
    RQ's own check-in then brings back only the time of the check-in, so the worker
    keeps scanning while health checks and manual recovery can't see it.
    """

    def heartbeat(
        self, timeout: int | None = None, pipeline: Pipeline | None = None
    ) -> None:
        if pipeline is None:
            with self.connection.pipeline() as own_pipeline:
                self.heartbeat(timeout, own_pipeline)
                own_pipeline.execute()
            return
        super().heartbeat(timeout, pipeline)
        pipeline.hset(self.key, mapping={**self.serialize(), "state": self.get_state()})
        register(self, pipeline)

    def fork_work_horse(self, job: Job, queue: Queue) -> None:
        self._job_started = datetime.now(UTC)
        super().fork_work_horse(job, queue)

    def monitor_work_horse(self, job: Job, queue: Queue) -> None:
        """Wait for a job's process, then settle whatever it left unfinished.

        A process can be killed before it saves an outcome. It has ended either way,
        so a scan it started that still says running was cut off.
        """
        # RQ clears the execution and uses up a retry while it handles a failure.
        execution_id = self.execution.id
        will_retry = job.should_retry
        super().monitor_work_horse(job, queue)
        job_ended = datetime.now(UTC)
        stop_leftover_processes(execution_id)
        try:
            scan_id = UUID(job.args[0])
        except Exception:
            logger.error("job_scan_id_invalid")
            return
        save_interruption(
            scan_id,
            "scan_interrupted",
            job_started=self._job_started,
            job_ended=job_ended,
            # RQ never retries a job that was stopped with its stop command.
            will_retry=will_retry
            and job.get_status(refresh=False) != JobStatus.STOPPED,
        )


def stop_leftover_processes(execution_id: str) -> None:
    """Stop programs that outlived the job process that started them.

    The scanner runs in its own session, so killing the job process doesn't reach it.
    Everything a job starts inherits its execution ID. Only Linux lists that under
    /proc, so on other systems the scanner runs until its own time limit.
    """
    marker = f"RQ_EXECUTION_ID={execution_id}".encode()
    for environment in PROCESSES.glob("[0-9]*/environ"):
        try:
            if marker in environment.read_bytes().split(b"\0"):
                os.kill(int(environment.parent.name), signal.SIGKILL)
        except OSError:
            continue  # It ended by itself, or belongs to another user.


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the ContainerGuard scan worker")
    parser.add_argument(
        "--burst",
        action="store_true",
        help="Process waiting jobs, then exit when the queue is empty",
    )
    args = parser.parse_args()
    get_max_active_scans()
    configure_logging()

    with get_redis_connection() as connection:
        worker = ScanWorker(
            [get_scan_queue(connection)],
            connection=connection,
            name=os.environ.get("RQ_WORKER_NAME", "").strip() or None,
            # Idle dequeue waits 75 seconds; busy jobs heartbeat every 30 seconds.
            # Both fit within the health probe's 120-second freshness window.
            worker_ttl=90,
        )
        worker.work(burst=args.burst, with_scheduler=True)


if __name__ == "__main__":
    main()
