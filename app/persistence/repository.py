from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.orm import Session

from app.api.schemas import (
    Finding as FindingResponse,
)
from app.api.schemas import (
    FindingPage,
    OperatingSystem,
    ScanAccepted,
    ScanDetails,
    ScanHistory,
    ScanRecord,
    ScanSubmission,
    Severity,
)
from app.persistence.admission import get_max_active_scans, reserve_scan_capacity
from app.persistence.artifacts import add_sbom_outcome
from app.persistence.findings import (
    byte_order,
    fix_condition,
    severity_rank,
    summarize_vulnerabilities,
)
from app.persistence.models import Finding, Image, SbomArtifact, Scan
from app.scanning.mock_scanner import build_mock_findings
from app.scanning.trivy.parser import ParsedFinding, ParsedScanMetadata
from app.scanning.trivy.runner import build_trivy_command
from app.scanning.trivy.sbom import SbomOutcome

SCAN_FAILURE_MESSAGES = {
    "image_not_found": "Image or tag was not found, or is not public",
    "registry_rate_limited": "Registry is limiting requests",
    "registry_unavailable": "Registry could not be reached or gave no usable answer",
    "image_unsupported": "Tag has no linux/amd64 image in a format that can be scanned",
    "scanner_timeout": "Scanner exceeded its execution deadline",
    "scanner_unavailable": "Scanner executable could not be started",
    "scanner_failed": "Scanner command failed",
    "output_limit": "Scanner exceeded its output limit",
    "invalid_report": "Scanner returned an invalid or mismatched report",
    "persistence_failed": "Scan results could not be saved",
    "scan_interrupted": "Scan was stopped before it finished",
}
# Failed submissions have their own code. Older scans use resolution_failed for every
# image that could not be resolved.
_KNOWN_FAILURE_CODES = SCAN_FAILURE_MESSAGES.keys() | {
    "enqueue_failed",
    "resolution_failed",
}


def _build_scan_records(submission: ScanSubmission) -> tuple[Scan, list[Finding]]:
    now = datetime.now(UTC)
    scan = Scan(
        id=uuid4(),
        submitted_reference=submission.image_reference,
        status="completed",
        created_at=now,
        completed_at=now,
    )
    findings = [
        Finding(
            scan_id=scan.id,
            vulnerability_id=sample.vulnerability_id,
            package_name=sample.package_name,
            package_type=sample.package_type,
            target="fictional/sample",
            installed_version=sample.installed_version,
            fixed_version=sample.fixed_version,
            severity=sample.severity.value,
            title=sample.title,
            occurrence_order=position,
        )
        for position, sample in enumerate(build_mock_findings())
    ]
    return scan, findings


def create_scan(session: Session, submission: ScanSubmission) -> ScanAccepted:
    scan, findings = _build_scan_records(submission)
    scan_id = scan.id

    with session.begin():
        session.add(scan)
        session.flush()
        session.add_all(findings)

    return ScanAccepted(
        scan_id=scan_id,
        status="completed",
        status_url=f"/api/v1/scans/{scan_id}",
    )


def _failure_code(error_details: str | None) -> str | None:
    code = (error_details or "").partition(":")[0]
    return code if code in _KNOWN_FAILURE_CODES else None


def get_scan(session: Session, scan_id: UUID) -> ScanDetails | None:
    statement = (
        select(Scan, Image)
        .outerjoin(Image, Scan.image_id == Image.id)
        .where(Scan.id == scan_id)
    )
    record = session.execute(statement).first()
    if record is None:
        return None
    scan, image = record
    return ScanDetails(
        scan_id=scan.id,
        image_reference=scan.submitted_reference,
        status=scan.status,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        digest=image.digest if image else None,
        platform=image.platform if image else None,
        scanner_name=scan.scanner_name,
        scanner_version=scan.scanner_version,
        scanner_database_metadata=scan.scanner_database_metadata,
        error_details=scan.error_details,
        failure_code=_failure_code(scan.error_details),
        package_count=scan.package_count,
        operating_system=OperatingSystem(
            family=scan.os_family,
            version=scan.os_version,
            support_ended=scan.os_support_ended,
        )
        if scan.os_support_ended is not None
        else None,
        vulnerabilities=summarize_vulnerabilities(session, scan.id)
        if scan.status == "completed"
        else None,
        mock=scan.scanner_name is None,
    )


def get_scan_history(session: Session, limit: int, offset: int) -> ScanHistory:
    total = session.scalar(select(func.count()).select_from(Scan))

    statement = (
        select(Scan)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(limit)
        .offset(offset)
    )
    scans = session.scalars(statement).all()

    return ScanHistory(
        items=[
            ScanRecord(
                scan_id=scan.id,
                image_reference=scan.submitted_reference,
                status=scan.status,
            )
            for scan in scans
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_scan_findings(
    session: Session,
    scan_id: UUID,
    limit: int,
    offset: int,
    severity: Severity | None = None,
    *,
    has_fix: bool | None = None,
    package_type: str | None = None,
    package_name: str | None = None,
    installed_version: str | None = None,
    sort: Literal["report", "severity"] = "report",
) -> FindingPage | None:
    scan = session.get(Scan, scan_id)
    if scan is None:
        return None

    conditions = [Finding.scan_id == scan_id]
    if severity is not None:
        conditions.append(Finding.severity == severity.value)
    if has_fix is not None:
        conditions.append(fix_condition(has_fix))
    for column, value in (
        (Finding.package_type, package_type),
        (Finding.package_name, package_name),
        (Finding.installed_version, installed_version),
    ):
        if value is not None:
            conditions.append(column == value)

    order = [Finding.occurrence_order, Finding.id]
    if sort == "severity":
        order = [
            severity_rank(),
            Finding.fixed_version.is_(None),
            byte_order(Finding.vulnerability_id),
            byte_order(Finding.package_path),
            *order,
        ]

    total = session.scalar(select(func.count()).select_from(Finding).where(*conditions))

    statement = (
        select(Finding).where(*conditions).order_by(*order).limit(limit).offset(offset)
    )
    findings = session.scalars(statement).all()

    return FindingPage(
        items=[
            FindingResponse(
                vulnerability_id=finding.vulnerability_id,
                package_name=finding.package_name,
                package_type=finding.package_type,
                package_path=finding.package_path,
                installed_version=finding.installed_version,
                fixed_version=finding.fixed_version,
                severity=finding.severity,
                title=finding.title,
                reference_url=finding.reference_url,
            )
            for finding in findings
        ],
        total=total,
        limit=limit,
        offset=offset,
        mock=scan.scanner_name is None,
    )


def create_queued_trivy_scan(session: Session, submission: ScanSubmission) -> UUID:
    scan_id = uuid4()

    scan = Scan(
        id=scan_id,
        submitted_reference=submission.image_reference,
        status="queued",
        created_at=datetime.now(UTC),
        scanner_name="trivy",
    )

    with session.begin():
        reserve_scan_capacity(session, limit=get_max_active_scans())
        session.add(scan)

    return scan_id


def claim_queued_trivy_scan(session: Session, scan_id: UUID) -> ScanSubmission | None:
    with session.begin():
        scan = session.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())

        if scan is None:
            raise ValueError("Scan does not exist")

        if scan.scanner_name != "trivy":
            raise ValueError("Scan is not a Trivy scan")

        if scan.status != "queued":
            return None

        submission = ScanSubmission(image_reference=scan.submitted_reference)
        scan.status = "running"
        scan.started_at = datetime.now(UTC)

    return submission


def start_trivy_scan(session: Session, submission: ScanSubmission) -> UUID:
    now = datetime.now(UTC)
    scan_id = uuid4()

    scan = Scan(
        id=scan_id,
        submitted_reference=submission.image_reference,
        status="running",
        created_at=now,
        started_at=now,
        scanner_name="trivy",
    )

    with session.begin():
        reserve_scan_capacity(session, limit=get_max_active_scans())
        session.add(scan)

    return scan_id


def _get_or_create_trivy_image(
    session: Session,
    pinned_reference: str,
    metadata: ParsedScanMetadata,
) -> UUID:
    reference = build_trivy_command(pinned_reference)[-1]
    repository_reference, digest = reference.rsplit("@", 1)
    registry, repository = repository_reference.split("/", 1)
    if metadata.reported_digest != digest or metadata.platform != "linux/amd64":
        raise ValueError("Scanner report does not match the resolved image")

    statement = (
        postgresql_insert(Image.__table__)
        .values(
            id=uuid4(),
            registry=registry,
            repository=repository,
            digest=digest,
            platform=metadata.platform,
        )
        .on_conflict_do_nothing(constraint="uq_images_identity")
        .returning(Image.id)
    )
    image_id = session.scalar(statement)
    if image_id is not None:
        return image_id
    return session.execute(
        select(Image.id).where(
            Image.registry_host == registry,
            Image.repository == repository,
            Image.digest == digest,
            Image.platform == metadata.platform,
        )
    ).scalar_one()


def _build_trivy_finding_records(
    scan_id: UUID, findings: list[ParsedFinding]
) -> list[Finding]:
    return [
        Finding(
            scan_id=scan_id,
            vulnerability_id=finding.vulnerability_id,
            package_name=finding.package_name,
            package_type=finding.package_type,
            target=finding.target,
            package_path=finding.package_path,
            installed_version=finding.installed_version,
            fixed_version=finding.fixed_version,
            severity=finding.severity.value,
            title=finding.title,
            reference_url=finding.reference_url,
            occurrence_order=finding.occurrence_order,
        )
        for finding in findings
    ]


def complete_trivy_scan(
    session: Session,
    scan_id: UUID,
    pinned_reference: str,
    metadata: ParsedScanMetadata,
    findings: list[ParsedFinding],
    scanner_database_metadata: dict | None = None,
    *,
    sbom_outcome: SbomOutcome | None = None,
) -> None:
    with session.begin():
        scan = session.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())

        if scan is None or scan.status != "running" or scan.scanner_name != "trivy":
            raise ValueError("Expected a running Trivy scan")

        scan.image_id = _get_or_create_trivy_image(session, pinned_reference, metadata)
        session.add_all(_build_trivy_finding_records(scan_id, findings))

        if sbom_outcome is not None:
            add_sbom_outcome(session, scan_id, sbom_outcome)

        scan.scanner_version = metadata.scanner_version
        scan.scanner_database_metadata = scanner_database_metadata
        scan.package_count = metadata.package_count
        scan.os_family = metadata.os_family
        scan.os_version = metadata.os_version
        scan.os_support_ended = metadata.os_support_ended
        scan.completed_at = datetime.now(UTC)
        scan.error_details = None
        scan.status = "completed"


def fail_trivy_scan(
    session: Session,
    scan_id: UUID,
    error_code: str,
) -> None:
    message = SCAN_FAILURE_MESSAGES.get(error_code)
    if message is None:
        raise ValueError("Unknown scan error code")

    with session.begin():
        scan = session.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())

        if scan is None or scan.status != "running" or scan.scanner_name != "trivy":
            raise ValueError("Expected a running Trivy scan")

        scan.error_details = f"{error_code}: {message}"
        scan.completed_at = datetime.now(UTC)
        scan.status = "failed"


def fail_interrupted_scan(
    session: Session,
    scan_id: UUID,
    error_code: str,
    *,
    job_started: datetime,
    job_ended: datetime,
    will_retry: bool,
) -> bool:
    """Record that a scan's job ended without saving an outcome.

    A running scan fails even when the job will be retried, because a retry only picks
    up queued scans. It must have started during this job: otherwise another job is
    still working on it. A queued scan fails once nothing is left to pick it up. A
    saved outcome is never replaced. Returns whether the scan was changed.
    """
    message = SCAN_FAILURE_MESSAGES.get(error_code)
    if message is None:
        raise ValueError("Unknown scan error code")

    with session.begin():
        # A killed process can hold the row until PostgreSQL notices that it is gone.
        session.execute(text("SET LOCAL lock_timeout = '10s'"))
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if scan is None or scan.scanner_name != "trivy":
            return False
        cut_off = (
            scan.status == "running"
            and scan.started_at is not None
            and job_started <= scan.started_at <= job_ended
        )
        abandoned = scan.status == "queued" and not will_retry
        if not (cut_off or abandoned):
            return False
        scan.error_details = f"{error_code}: {message}"
        scan.completed_at = datetime.now(UTC)
        scan.status = "failed"
    return True


def fail_queued_scan(session: Session, scan_id: UUID) -> None:
    with session.begin():
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if scan is None:
            raise ValueError("Scan does not exist")
        if scan.status != "queued":
            return
        if scan.scanner_name != "trivy":
            raise ValueError("Scan is not a Trivy scan")
        scan.status = "failed"
        scan.completed_at = datetime.now(UTC)
        scan.error_details = (
            "enqueue_failed: Scan could not be submitted to the worker queue"
        )


def requeue_trivy_scan(session: Session, scan_id: UUID, error_code: str) -> None:
    message = SCAN_FAILURE_MESSAGES.get(error_code)
    if message is None:
        raise ValueError("Unknown scan error code")

    with session.begin():
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if scan is None or scan.status != "running" or scan.scanner_name != "trivy":
            raise ValueError("Expected a running Trivy scan")

        scan.status = "queued"
        scan.started_at = None
        scan.completed_at = None
        scan.error_details = f"{error_code}: {message}"


def prepare_scan_recovery(
    session: Session, scan_id: UUID, *, workers_stopped: bool = False
) -> None:
    if not workers_stopped:
        raise ValueError("Stop all scan workers before recovery")

    with session.begin():
        scan = session.scalar(
            select(Scan)
            .where(Scan.id == scan_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        if (
            scan is None
            or scan.status not in {"queued", "running"}
            or scan.scanner_name != "trivy"
        ):
            raise ValueError("Expected a queued or running Trivy scan")

        finding_count = session.scalar(
            select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)
        )
        artifact_exists = session.scalar(
            select(SbomArtifact.id).where(SbomArtifact.scan_id == scan_id).limit(1)
        )
        if scan.image_id is not None or finding_count or artifact_exists is not None:
            raise ValueError("Scan already has saved results")

        scan.status = "queued"
        scan.started_at = None
        scan.completed_at = None
        scan.error_details = "recovery_requested: Scan was manually prepared for retry"
