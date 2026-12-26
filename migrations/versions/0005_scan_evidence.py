"""Record scan evidence and keep one decision per evaluator version."""

import hashlib
import json

import sqlalchemy as sa
from alembic import context, op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

MAX_SBOM_BYTES = 10 * 1024 * 1024


def _count_packages(connection, scan_id):
    """Count the packages in a saved inventory; any doubt gives None."""
    payload, size_bytes, sha256 = connection.execute(
        sa.text(
            "SELECT CASE WHEN octet_length(payload) <= :limit THEN payload END, "
            "size_bytes, sha256 FROM sbom_artifacts WHERE scan_id = :scan_id"
        ),
        {"limit": MAX_SBOM_BYTES, "scan_id": scan_id},
    ).one()
    if (
        payload is None
        or len(payload) != size_bytes
        or hashlib.sha256(payload).hexdigest() != sha256
    ):
        return None
    try:
        document = json.loads(payload.decode("utf-8"))
    except ValueError, RecursionError:
        return None
    components = document.get("components") if isinstance(document, dict) else None
    if not isinstance(components, list) or any(
        not isinstance(component, dict) for component in components
    ):
        return None
    return sum(component.get("type") == "library" for component in components)


def _fill_package_counts() -> None:
    connection = op.get_bind()
    scan_ids = connection.scalars(
        sa.text(
            "SELECT scans.id FROM scans "
            "JOIN sbom_artifacts ON sbom_artifacts.scan_id = scans.id "
            "WHERE scans.status = 'completed' AND sbom_artifacts.status = 'available'"
        )
    ).all()
    # A payload can be 10 MiB, so only one is held in memory at a time.
    for scan_id in scan_ids:
        package_count = _count_packages(connection, scan_id)
        if package_count is not None:
            connection.execute(
                sa.text("UPDATE scans SET package_count = :count WHERE id = :scan_id"),
                {"count": package_count, "scan_id": scan_id},
            )


def upgrade() -> None:
    op.add_column("scans", sa.Column("package_count", sa.Integer(), nullable=True))
    op.add_column("scans", sa.Column("os_family", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("os_version", sa.Text(), nullable=True))
    op.add_column("scans", sa.Column("os_support_ended", sa.Boolean(), nullable=True))
    op.create_check_constraint("ck_scans_package_count", "scans", "package_count >= 0")
    op.add_column("findings", sa.Column("reference_url", sa.Text(), nullable=True))

    op.create_unique_constraint(
        "uq_evaluations_scan_version_evaluator",
        "evaluations",
        ["scan_id", "policy_version_id", "evaluator_version"],
    )
    op.drop_constraint("uq_evaluations_scan_version", "evaluations", type_="unique")
    op.drop_constraint("ck_evaluations_outcome", "evaluations", type_="check")
    op.create_check_constraint(
        "ck_evaluations_outcome",
        "evaluations",
        "outcome IN ('passed', 'failed', 'error', 'nothing_to_check')",
    )
    op.drop_constraint("ck_evaluations_error", "evaluations", type_="check")
    op.create_check_constraint(
        "ck_evaluations_error",
        "evaluations",
        "(outcome IN ('passed', 'failed', 'nothing_to_check') "
        "AND error_code IS NULL AND error_details IS NULL) OR (outcome = 'error' "
        "AND error_code IS NOT NULL AND error_code = 'invalid_evidence' "
        "AND error_details IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_evaluations_nothing_to_check",
        "evaluations",
        "outcome <> 'nothing_to_check' OR json_array_length(rules) = 0",
    )

    # Generated SQL has no rows to read, so those counts stay "not recorded".
    if not context.is_offline_mode():
        _fill_package_counts()


def downgrade() -> None:
    # Fails without changing anything if a saved evaluation breaks the old rules.
    # Otherwise the recorded scan evidence and links are dropped.
    op.create_unique_constraint(
        "uq_evaluations_scan_version",
        "evaluations",
        ["scan_id", "policy_version_id"],
    )
    op.drop_constraint("ck_evaluations_outcome", "evaluations", type_="check")
    op.create_check_constraint(
        "ck_evaluations_outcome",
        "evaluations",
        "outcome IN ('passed', 'failed', 'error')",
    )
    op.drop_constraint("ck_evaluations_error", "evaluations", type_="check")
    op.create_check_constraint(
        "ck_evaluations_error",
        "evaluations",
        "(outcome IN ('passed', 'failed') AND error_code IS NULL "
        "AND error_details IS NULL) OR (outcome = 'error' "
        "AND error_code IS NOT NULL AND error_code = 'invalid_evidence' "
        "AND error_details IS NOT NULL)",
    )
    op.drop_constraint("ck_evaluations_nothing_to_check", "evaluations", type_="check")
    op.drop_constraint(
        "uq_evaluations_scan_version_evaluator", "evaluations", type_="unique"
    )
    op.drop_column("findings", "reference_url")
    op.drop_constraint("ck_scans_package_count", "scans", type_="check")
    op.drop_column("scans", "os_support_ended")
    op.drop_column("scans", "os_version")
    op.drop_column("scans", "os_family")
    op.drop_column("scans", "package_count")
