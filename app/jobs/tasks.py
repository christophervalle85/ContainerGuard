import logging
from datetime import UTC, datetime
from uuid import UUID

from rq import get_current_job
from rq.timeouts import JobTimeoutException
from sqlalchemy.orm import Session

from app.logging_config import bind_scan_context, configure_logging
from app.persistence import repository
from app.persistence.database import get_engine
from app.scanning.workflow import ScanWorkflowError, process_queued_trivy_scan

logger = logging.getLogger(__name__)


def save_interruption(
    scan_id: UUID,
    error_code: str,
    *,
    job_started: datetime,
    job_ended: datetime,
    will_retry: bool,
) -> None:
    """Mark a scan failed after its job was cut off, without raising."""
    context = {"scan_id": str(scan_id), "error_code": error_code}
    try:
        with Session(get_engine()) as session:
            saved = repository.fail_interrupted_scan(
                session,
                scan_id,
                error_code,
                job_started=job_started,
                job_ended=job_ended,
                will_retry=will_retry,
            )
    except Exception:
        # The original problem may be the database. The scan needs manual recovery.
        logger.error("scan_interruption_not_saved", extra=context)
        return
    if saved:
        logger.warning("scan_failed", extra=context)


def run_scan(scan_id: str) -> str:
    parsed_id = UUID(scan_id)
    # SpawnWorker starts a fresh interpreter; configure logging in that child too.
    configure_logging()
    job = get_current_job()
    allow_retry = job is not None and (job.retries_left or 0) > 0

    with bind_scan_context(str(parsed_id), job.id if job is not None else None):
        logger.info("job_started")
        job_started = datetime.now(UTC)
        try:
            with Session(get_engine()) as session:
                result_id = process_queued_trivy_scan(
                    session,
                    parsed_id,
                    allow_retry=allow_retry,
                )
        except ScanWorkflowError:
            logger.info("job_retry_requested")
            raise
        except Exception as error:
            logger.error("job_interrupted")
            save_interruption(
                parsed_id,
                "scanner_timeout"
                if isinstance(error, JobTimeoutException)
                else "scan_interrupted",
                job_started=job_started,
                job_ended=datetime.now(UTC),
                will_retry=allow_retry,
            )
            # RQ stores and logs exception tracebacks outside our JSON formatter.
            raise RuntimeError("Scan job interrupted; inspect scan status") from None
        logger.info("job_finished")
        return str(result_id)
