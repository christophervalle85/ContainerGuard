from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import inspect

from app.persistence.models import Base
from tests.database_support import isolated_model_connection


def test_initial_migration_matches_models_and_can_be_reapplied() -> None:
    assert Path("alembic.ini").is_file(), "Alembic configuration is not implemented"
    with isolated_model_connection() as connection:
        schema = connection.get_execution_options()["schema_translate_map"][None]
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
        previous_default = connection.dialect.default_schema_name
        connection.dialect.default_schema_name = schema
        try:
            config = Config("alembic.ini")
            config.attributes["connection"] = connection
            assert inspect(connection).get_table_names(schema=schema) == []

            command.upgrade(config, "head")
            assert set(inspect(connection).get_table_names(schema=schema)) == {
                "images",
                "scans",
                "findings",
                "alembic_version",
                "sbom_artifacts",
                "policies",
                "policy_versions",
                "evaluations",
            }
            context = MigrationContext.configure(connection)
            assert context.get_current_revision() == "0005"
            assert compare_metadata(context, Base.metadata) == []

            checks = inspect(connection).get_check_constraints("scans", schema=schema)
            assert "ck_scans_status" in {check["name"] for check in checks}
            checks = inspect(connection).get_check_constraints(
                "findings", schema=schema
            )
            assert "ck_findings_severity" in {check["name"] for check in checks}
            finding_fk = inspect(connection).get_foreign_keys("findings", schema=schema)
            assert finding_fk[0]["options"]["ondelete"] == "CASCADE"
            scan_fk = inspect(connection).get_foreign_keys("scans", schema=schema)
            assert scan_fk[0]["options"]["ondelete"] == "RESTRICT"

            command.upgrade(config, "head")
            command.downgrade(config, "base")
            assert inspect(connection).get_table_names(schema=schema) == [
                "alembic_version"
            ]
            command.upgrade(config, "head")
            assert compare_metadata(context, Base.metadata) == []
        finally:
            connection.dialect.default_schema_name = previous_default


def test_artifact_upgrade_preserves_old_scan_and_findings():
    from uuid import uuid4

    from sqlalchemy import text

    with isolated_model_connection() as connection:
        schema = connection.get_execution_options()["schema_translate_map"][None]
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")
        scan_id, finding_id = uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO scans (id, submitted_reference, status, created_at) "
                "VALUES (:id, 'docker.io/library/alpine:3.20.0', 'completed', now())"
            ),
            {"id": scan_id},
        )
        connection.execute(
            text(
                "INSERT INTO findings (id, scan_id, vulnerability_id, package_name, "
                "package_type, target, installed_version, severity, title, "
                "occurrence_order) VALUES (:id, :scan, 'CVE-example', 'busybox', "
                "'apk', 'alpine', '1.0', 'HIGH', 'Retained finding', 0)"
            ),
            {"id": finding_id, "scan": scan_id},
        )
        command.upgrade(config, "head")
        assert (
            connection.scalar(
                text("SELECT status FROM scans WHERE id=:id"), {"id": scan_id}
            )
            == "completed"
        )
        assert (
            connection.scalar(
                text("SELECT title FROM findings WHERE id=:id"), {"id": finding_id}
            )
            == "Retained finding"
        )
        assert connection.scalar(text("SELECT count(*) FROM sbom_artifacts")) == 0
        command.downgrade(config, "0001")
        assert connection.scalar(text("SELECT count(*) FROM findings")) == 1


def test_policy_upgrade_preserves_saved_artifact_and_scan():
    from uuid import uuid4

    from sqlalchemy import text

    with isolated_model_connection() as connection:
        schema = connection.get_execution_options()["schema_translate_map"][None]
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "0002")
        scan_id, artifact_id = uuid4(), uuid4()
        connection.execute(
            text(
                "INSERT INTO scans (id, submitted_reference, status, created_at) "
                "VALUES (:id, 'alpine', 'completed', now())"
            ),
            {"id": scan_id},
        )
        connection.execute(
            text(
                "INSERT INTO sbom_artifacts (id, scan_id, status, created_at, "
                "error_code, error_details) VALUES (:id, :scan, 'failed', now(), "
                "'sbom_timeout', 'Retained outcome')"
            ),
            {"id": artifact_id, "scan": scan_id},
        )
        command.upgrade(config, "head")
        assert (
            connection.scalar(
                text("SELECT status FROM scans WHERE id=:id"), {"id": scan_id}
            )
            == "completed"
        )
        assert (
            connection.scalar(
                text("SELECT error_details FROM sbom_artifacts WHERE id=:id"),
                {"id": artifact_id},
            )
            == "Retained outcome"
        )
        for table in ("policies", "policy_versions", "evaluations"):
            assert connection.scalar(text(f"SELECT count(*) FROM {table}")) == 0
        command.downgrade(config, "0002")
        assert connection.scalar(text("SELECT count(*) FROM sbom_artifacts")) == 1


def test_finding_position_upgrade_keeps_rows_and_downgrade_never_drops_them():
    from uuid import uuid4

    import pytest
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    insert = text(
        "INSERT INTO findings (id, scan_id, vulnerability_id, package_name, "
        "package_type, target, installed_version, severity, title, "
        "occurrence_order) VALUES (:id, :scan, 'CVE-example', 'wheel', "
        "'python-pkg', 'Python', '1.0', 'HIGH', 'Retained finding', :position)"
    )
    count = text("SELECT count(*) FROM findings")
    with isolated_model_connection() as connection:
        schema = connection.get_execution_options()["schema_translate_map"][None]
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "0003")
        scan_id = uuid4()
        connection.execute(
            text(
                "INSERT INTO scans (id, submitted_reference, status, created_at) "
                "VALUES (:id, 'python', 'completed', now())"
            ),
            {"id": scan_id},
        )
        connection.execute(insert, {"id": uuid4(), "scan": scan_id, "position": 0})
        command.upgrade(config, "0004")
        assert connection.scalar(text("SELECT package_path FROM findings")) is None

        command.downgrade(config, "0003")
        assert connection.scalar(count) == 1
        command.upgrade(config, "0004")

        connection.execute(insert, {"id": uuid4(), "scan": scan_id, "position": 1})
        with pytest.raises(IntegrityError), connection.begin_nested():
            connection.execute(insert, {"id": uuid4(), "scan": scan_id, "position": 1})
        with pytest.raises(IntegrityError), connection.begin_nested():
            command.downgrade(config, "0003")
        assert connection.scalar(count) == 2


def test_scan_evidence_upgrade_fills_counts_and_never_changes_evaluations():
    import hashlib
    import json
    from uuid import uuid4

    import pytest
    from sqlalchemy import event, text
    from sqlalchemy.exc import IntegrityError

    def inventory(*types):
        return json.dumps({"components": [{"type": kind} for kind in types]}).encode()

    # Each saved payload with the count expected from it.
    payloads = {
        "good": (inventory("operating-system", "library", "library"), 2),
        "no-packages": (inventory("operating-system"), 0),
        "empty": (inventory(), 0),
        "wrong-checksum": (inventory("library"), None),
        "invalid-json": (b"{not json", None),
        "not-utf8": (b"\xff\xfe", None),
        "not-an-object": (b"[]", None),
        "deep-nesting": (b"[" * 1_000_000, None),
        "no-components": (b"{}", None),
        "components-object": (b'{"components": {"type": "library"}}', None),
        "component-text": (b'{"components": [{"type": "library"}, "x"]}', None),
        "unfinished": (inventory("library"), None),
        "largest": (inventory("library").ljust(10 * 1024 * 1024), 1),
        "failed": (None, None),
        "none": (None, None),
    }
    add_scan = text(
        "INSERT INTO scans (id, submitted_reference, status, created_at) "
        "VALUES (:id, 'image', :status, now())"
    )
    add_evaluation = text(
        "INSERT INTO evaluations (id, scan_id, policy_version_id, created_at, "
        "evaluator_version, outcome, counts, rules, rule_snapshot) VALUES "
        "(:id, :scan, :version, now(), :evaluator, :outcome, "
        "'{\"HIGH\":  0}', '[]', '{\"max_high\":  5}')"
    )
    # A row's location changes when it is rewritten, even with the same values.
    evaluations = text(
        "SELECT ctid::text, evaluations::text FROM evaluations ORDER BY id"
    )
    with isolated_model_connection() as connection:
        schema = connection.get_execution_options()["schema_translate_map"][None]
        connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
        config = Config("alembic.ini")
        config.attributes["connection"] = connection
        command.upgrade(config, "0004")
        scans = {name: uuid4() for name in payloads}
        for name, (payload, _) in payloads.items():
            status = "running" if name == "unfinished" else "completed"
            connection.execute(add_scan, {"id": scans[name], "status": status})
            if payload is not None:
                digest = hashlib.sha256(payload).hexdigest()
                connection.execute(
                    text(
                        "INSERT INTO sbom_artifacts (id, scan_id, status, created_at, "
                        "format, format_version, scanner_version, pinned_reference, "
                        "platform, payload, size_bytes, sha256) VALUES (:id, :scan, "
                        "'available', now(), 'CycloneDX', '1.7', '0.75.0', 'image', "
                        "'linux/amd64', :payload, :size, :sha256)"
                    ),
                    {
                        "id": uuid4(),
                        "scan": scans[name],
                        "payload": payload,
                        "size": len(payload),
                        "sha256": "0" * 64 if name == "wrong-checksum" else digest,
                    },
                )
        connection.execute(
            text(
                "INSERT INTO sbom_artifacts (id, scan_id, status, created_at, "
                "error_code, error_details) VALUES (:id, :scan, 'failed', now(), "
                "'sbom_timeout', 'Saved failure')"
            ),
            {"id": uuid4(), "scan": scans["failed"]},
        )
        policy_id, version_id = uuid4(), uuid4()
        connection.execute(
            text("INSERT INTO policies VALUES (:id, 'release', now())"),
            {"id": policy_id},
        )
        connection.execute(
            text(
                "INSERT INTO policy_versions VALUES "
                "(:id, :policy, 1, now(), 0, 5, false, 'fail')"
            ),
            {"id": version_id, "policy": policy_id},
        )

        def evaluate(name, evaluator, outcome):
            connection.execute(
                add_evaluation,
                {
                    "id": uuid4(),
                    "scan": scans[name],
                    "version": version_id,
                    "evaluator": evaluator,
                    "outcome": outcome,
                },
            )

        for name in scans:
            evaluate(name, 1, "passed")
        before = connection.execute(evaluations).all()

        payload_reads = []

        def capture(conn, cursor, statement, parameters, context, executemany):
            if "payload" in statement.lower():
                payload_reads.append(statement)

        event.listen(connection, "before_cursor_execute", capture)
        try:
            command.upgrade(config, "0005")
        finally:
            event.remove(connection, "before_cursor_execute", capture)
        # One read for each saved inventory of a completed scan.
        assert len(payload_reads) == len(payloads) - 3
        saved = connection.execute(
            text(
                "SELECT id, package_count, os_family, os_version, os_support_ended "
                "FROM scans"
            )
        ).all()
        assert {row.id: row.package_count for row in saved} == {
            scans[name]: count for name, (_, count) in payloads.items()
        }
        assert {tuple(row[2:]) for row in saved} == {(None, None, None)}
        assert connection.execute(evaluations).all() == before

        # Nothing the old rules reject was saved yet, so both directions work.
        command.downgrade(config, "0004")
        assert connection.execute(evaluations).all() == before
        command.upgrade(config, "0005")
        assert connection.execute(evaluations).all() == before

        for name, evaluator, outcome in (
            ("good", 2, "passed"),
            ("no-packages", 2, "nothing_to_check"),
        ):
            attempt = connection.begin_nested()
            evaluate(name, evaluator, outcome)
            if outcome == "nothing_to_check":
                # Leave the new outcome as the only thing the old rules reject.
                connection.execute(
                    text(
                        "DELETE FROM evaluations "
                        "WHERE scan_id = :scan AND evaluator_version = 1"
                    ),
                    {"scan": scans[name]},
                )
            changed = connection.execute(evaluations).all()
            with pytest.raises(IntegrityError), connection.begin_nested():
                command.downgrade(config, "0004")
            assert connection.execute(evaluations).all() == changed
            context = MigrationContext.configure(connection)
            assert context.get_current_revision() == "0005"
            assert (
                connection.scalar(
                    text("SELECT package_count FROM scans WHERE id = :id"),
                    {"id": scans["good"]},
                )
                == 2
            )
            attempt.rollback()
