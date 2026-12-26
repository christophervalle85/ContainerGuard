"""Count saved findings and group them by package in PostgreSQL."""

from uuid import UUID

from sqlalchemy import ColumnElement, and_, case, collate, func, select, true
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.orm import Session

from app.api.schemas import (
    PackageFacets,
    PackageGroup,
    PackagePage,
    Severity,
    VulnerabilitySummary,
)
from app.persistence.models import Finding, Scan


def byte_order(column) -> ColumnElement[str]:
    """Sort text the same way whatever locale the database was created with."""
    return collate(column, "C")


def fix_condition(has_fix: bool) -> ColumnElement[bool]:
    if has_fix:
        return Finding.fixed_version.is_not(None)
    return Finding.fixed_version.is_(None)


def severity_rank() -> ColumnElement[int]:
    return case(
        {severity.value: rank for rank, severity in enumerate(Severity)},
        value=Finding.severity,
    )


def _severity_counts(condition: ColumnElement[bool]) -> list[ColumnElement[int]]:
    return [
        func.count()
        .filter(and_(Finding.severity == severity.value, condition))
        .label(severity.value)
        for severity in Severity
    ]


def _counts(row) -> dict[Severity, int]:
    return {severity: getattr(row, severity.value) for severity in Severity}


def _distinct_values(column) -> ColumnElement[list[str]]:
    value = byte_order(column)
    return func.array_agg(aggregate_order_by(value.distinct(), value)).filter(
        column.is_not(None)
    )


def summarize_vulnerabilities(session: Session, scan_id: UUID) -> VulnerabilitySummary:
    row = session.execute(
        select(
            func.count().label("total"),
            func.count(Finding.fixed_version).label("with_fix"),
            *_severity_counts(true()),
        ).where(Finding.scan_id == scan_id)
    ).one()
    return VulnerabilitySummary(
        total=row.total, with_fix=row.with_fix, counts=_counts(row)
    )


def get_scan_packages(
    session: Session,
    scan_id: UUID,
    limit: int,
    offset: int,
    severity: Severity | None = None,
    has_fix: bool | None = None,
) -> PackagePage | None:
    scan = session.get(Scan, scan_id)
    if scan is None:
        return None

    in_scan = Finding.scan_id == scan_id
    severity_matches = (
        Finding.severity == severity.value if severity is not None else true()
    )
    fix_matches = fix_condition(has_fix) if has_fix is not None else true()

    package = (Finding.package_type, Finding.package_name, Finding.installed_version)
    counts = _severity_counts(true())
    groups = (
        select(
            *package,
            func.count().label("total"),
            func.count(Finding.fixed_version).label("with_fix"),
            _distinct_values(Finding.fixed_version).label("fix_versions"),
            _distinct_values(Finding.package_path).label("locations"),
            *counts,
        )
        .where(in_scan, severity_matches, fix_matches)
        .group_by(*package)
    )
    rows = session.execute(
        groups.order_by(
            *(count.desc() for count in counts),
            byte_order(Finding.package_name),
            byte_order(Finding.installed_version),
            byte_order(Finding.package_type),
        )
        .limit(limit)
        .offset(offset)
    ).all()
    total = session.scalar(
        select(func.count()).select_from(
            select(*package)
            .where(in_scan, severity_matches, fix_matches)
            .distinct()
            .subquery()
        )
    )
    # Each filter's own counts ignore that filter, so they show what choosing
    # another value would give.
    facets = session.execute(
        select(
            func.count().filter(fix_matches).label("total"),
            func.count(Finding.fixed_version)
            .filter(severity_matches)
            .label("with_fix"),
            *_severity_counts(fix_matches),
        ).where(in_scan)
    ).one()

    return PackagePage(
        items=[
            PackageGroup(
                package_type=row.package_type,
                package_name=row.package_name,
                installed_version=row.installed_version,
                counts=_counts(row),
                total=row.total,
                with_fix=row.with_fix,
                fix_versions=row.fix_versions or [],
                fixed_version=row.fix_versions[0]
                if row.fix_versions and len(row.fix_versions) == 1
                else None,
                locations=row.locations or [],
            )
            for row in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
        facets=PackageFacets(
            counts=_counts(facets), total=facets.total, with_fix=facets.with_fix
        ),
        mock=scan.scanner_name is None,
    )
