"""Evaluate fixed scan evidence and preserve every saved result.

A scan has one result for each policy version and evaluator version.
"""

from typing import Literal
from uuid import UUID

from sqlalchemy import and_, case, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, aliased

from app.api.schemas import Severity
from app.persistence import artifacts
from app.persistence.models import (
    Evaluation,
    Finding,
    Image,
    Policy,
    PolicyVersion,
    Scan,
)
from app.policies.evaluator import (
    EVALUATOR_VERSION,
    EvaluationEvidence,
    evaluate_policy,
)
from app.policies.schemas import EvaluationPage, EvaluationRecord, PolicyRules
from app.scanning.trivy.runner import build_trivy_command

_INVALID_EVIDENCE_MESSAGE = "Saved scan evidence could not be verified"


class ScanNotFound(LookupError):
    pass


class PolicyVersionNotFound(LookupError):
    pass


class IneligibleScan(RuntimeError):
    pass


def _result_query(scan_id: UUID):
    # Rank all of the scan's results, so filters and paging can't change the answer.
    ranked = (
        select(
            Evaluation.id,
            func.row_number()
            .over(
                partition_by=PolicyVersion.policy_id,
                order_by=(
                    PolicyVersion.version_number.desc(),
                    Evaluation.evaluator_version.desc(),
                ),
            )
            .label("position"),
        )
        .join(PolicyVersion, PolicyVersion.id == Evaluation.policy_version_id)
        .where(Evaluation.scan_id == scan_id)
        .subquery()
    )
    current = ranked.c.position == 1

    latest, any_version = aliased(PolicyVersion), aliased(PolicyVersion)
    highest_number = (
        select(func.max(any_version.version_number))
        .where(any_version.policy_id == PolicyVersion.policy_id)
        .correlate(PolicyVersion)
        .scalar_subquery()
    )
    statement = (
        select(Evaluation, PolicyVersion, Policy.name, current, latest)
        .join(ranked, ranked.c.id == Evaluation.id)
        .join(PolicyVersion, PolicyVersion.id == Evaluation.policy_version_id)
        .join(Policy, Policy.id == PolicyVersion.policy_id)
        .join(
            latest,
            and_(
                latest.policy_id == PolicyVersion.policy_id,
                latest.version_number == highest_number,
            ),
        )
    )

    outcome = Evaluation.outcome
    on_latest = latest.id == PolicyVersion.id
    # A pass on an older version leads one on the newest, because the newer rules
    # haven't been checked.
    leading_rank = case(
        (ranked.c.position != 1, 6),
        (and_(outcome == "failed", on_latest), 0),
        (outcome == "failed", 1),
        (outcome == "error", 2),
        (outcome == "nothing_to_check", 3),
        (and_(outcome == "passed", ~on_latest), 4),
        else_=5,
    )
    return statement, leading_rank


def _record(result) -> EvaluationRecord:
    row, version, policy_name, current, latest = result
    return EvaluationRecord(
        evaluation_id=row.id,
        scan_id=row.scan_id,
        policy_id=version.policy_id,
        policy_name=policy_name,
        policy_version_id=row.policy_version_id,
        version_number=version.version_number,
        current=current,
        latest_policy_version_id=latest.id,
        latest_version_number=latest.version_number,
        rule_snapshot=row.rule_snapshot,
        evaluator_version=row.evaluator_version,
        outcome=row.outcome,
        counts=row.counts,
        rules=row.rules,
        created_at=row.created_at,
        error_code=row.error_code,
        error_details=row.error_details,
    )


def evaluate_scan(
    session: Session, scan_id: UUID, policy_version_id: UUID
) -> EvaluationRecord:
    with session.begin():
        statement, _ = _result_query(scan_id)
        same_check = statement.where(
            Evaluation.policy_version_id == policy_version_id,
            Evaluation.evaluator_version == EVALUATOR_VERSION,
        )
        saved = session.execute(same_check).first()
        if saved is not None:
            return _record(saved)

        scan = session.get(Scan, scan_id)
        if scan is None:
            raise ScanNotFound
        version = session.get(PolicyVersion, policy_version_id)
        if version is None:
            raise PolicyVersionNotFound
        if (
            scan.status != "completed"
            or scan.scanner_name != "trivy"
            or scan.image_id is None
            or session.get(Image, scan.image_id) is None
        ):
            raise IneligibleScan
        image = session.get(Image, scan.image_id)
        rules = PolicyRules(
            max_critical=version.max_critical,
            max_high=version.max_high,
            require_sbom=version.require_sbom,
            unknown_severity_action=version.unknown_severity_action,
        )
        counts = dict.fromkeys(Severity, 0)
        decision = None
        try:
            groups = session.execute(
                select(Finding.severity, func.count())
                .where(Finding.scan_id == scan_id)
                .group_by(Finding.severity)
            )
            for severity, count in groups:
                counts[Severity(severity)] = count
            # Scan identity must be usable even when an SBOM is optional or absent.
            build_trivy_command(
                f"{image.registry_host}/{image.repository}@{image.digest}"
            )
            if (
                image.platform != "linux/amd64"
                or not isinstance(scan.scanner_version, str)
                or not scan.scanner_version.strip()
            ):
                raise ValueError("Invalid scan identity")
            sbom_available = False
            try:
                artifacts.load_verified_sbom(session, scan_id)
                sbom_available = True
            except artifacts.SbomUnavailable:
                pass
            decision = evaluate_policy(
                rules,
                EvaluationEvidence(counts, sbom_available, scan.package_count),
            )
        except artifacts.SbomIntegrityError, ValueError:
            # Fixed public details; never persist scanner or database diagnostics.
            pass

        values = dict(
            scan_id=scan_id,
            policy_version_id=policy_version_id,
            evaluator_version=EVALUATOR_VERSION,
            rule_snapshot=rules.model_dump(mode="json"),
            outcome=decision.outcome if decision is not None else "error",
            counts={severity.value: count for severity, count in counts.items()},
            rules=[rule.model_dump(mode="json") for rule in decision.rules]
            if decision is not None
            else [],
            error_code=None if decision is not None else "invalid_evidence",
            error_details=None if decision is not None else _INVALID_EVIDENCE_MESSAGE,
        )
        session.execute(
            insert(Evaluation)
            .values(**values)
            .on_conflict_do_nothing(
                index_elements=[
                    Evaluation.scan_id,
                    Evaluation.policy_version_id,
                    Evaluation.evaluator_version,
                ]
            )
        )
        winner = session.execute(same_check).one()
        return _record(winner)


def list_evaluations(
    session: Session,
    scan_id: UUID,
    *,
    limit: int,
    offset: int,
    sort: Literal["newest", "leading"] = "newest",
) -> EvaluationPage:
    if session.get(Scan, scan_id) is None:
        raise ScanNotFound
    total = session.scalar(
        select(func.count())
        .select_from(Evaluation)
        .where(Evaluation.scan_id == scan_id)
    )
    statement, leading_rank = _result_query(scan_id)
    order = [Evaluation.created_at.desc(), Evaluation.id.desc()]
    if sort == "leading":
        order = [leading_rank, *order]
    rows = session.execute(statement.order_by(*order).limit(limit).offset(offset))
    return EvaluationPage(
        items=[_record(row) for row in rows], total=total, limit=limit, offset=offset
    )
