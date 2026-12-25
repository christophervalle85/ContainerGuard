"""Identify findings by their report position and store the package path."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("package_path", sa.Text(), nullable=True))
    op.drop_constraint("uq_findings_occurrence", "findings", type_="unique")
    op.drop_index("ix_findings_scan_order", table_name="findings")
    op.create_unique_constraint(
        "uq_findings_scan_order", "findings", ["scan_id", "occurrence_order"]
    )


def downgrade() -> None:
    # Fails without changing anything if a scan holds findings the old rule rejects.
    # Otherwise the saved package paths are dropped.
    op.create_unique_constraint(
        "uq_findings_occurrence",
        "findings",
        [
            "scan_id",
            "vulnerability_id",
            "package_name",
            "package_type",
            "target",
            "installed_version",
        ],
    )
    op.drop_constraint("uq_findings_scan_order", "findings", type_="unique")
    op.create_index(
        "ix_findings_scan_order",
        "findings",
        ["scan_id", "occurrence_order"],
        unique=False,
    )
    op.drop_column("findings", "package_path")
