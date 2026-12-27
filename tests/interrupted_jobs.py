"""Jobs that a worker's separate scan process can import and run in tests."""

import os
import signal
import subprocess
import sys
import time

from rq import Worker, get_current_job

from app.jobs import health


def finish(scan_id: str) -> None:
    """End normally without having saved anything."""


def die_without_reporting(scan_id: str) -> None:
    os.kill(os.getpid(), signal.SIGKILL)


def hang(scan_id: str) -> None:
    get_current_job().connection.set(running_key(scan_id), 1, ex=60)
    time.sleep(30)


def running_key(scan_id: str) -> str:
    return f"test_running:{scan_id}"


def die_and_leave_a_program_running(scan_id: str, pid_path: str) -> None:
    # Trivy runs in its own session too, so signals to the job don't reach it.
    left_over = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True
    )
    with open(pid_path, "w") as pid_file:
        pid_file.write(str(left_over.pid))
    die_without_reporting(scan_id)


def lose_the_worker_record(worker_name: str) -> bool:
    """Expire the busy worker's record, then report whether a check-in restored it."""
    connection = get_current_job().connection
    key = Worker.redis_worker_namespace_prefix + worker_name
    with connection.pipeline() as pipeline:
        pipeline.delete(key)
        pipeline.srem(Worker.redis_workers_keys, key)
        pipeline.execute()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if health.worker_is_healthy(connection, worker_name):
            return connection.hget(key, "state") == b"busy"
        time.sleep(0.1)
    return False
