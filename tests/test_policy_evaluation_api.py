from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.main import app
from app.persistence import policies
from app.persistence.models import Evaluation, SbomArtifact, Scan
from app.policies.schemas import PolicyRules
from app.scanning.trivy.sbom import SbomOutcome
from tests.test_policy_evaluations import add_high_occurrences, policy
from tests.test_policy_schemas import RULES
from tests.test_sbom_api import (  # noqa: F401
    api_database,
    parsed,
    seed,
    unavailable_database,
)


def path(scan_id):
    return f"/api/v1/scans/{scan_id}/evaluations"


def test_post_duplicate_and_list_saved_result(api_database):  # noqa: F811
    version = policy(api_database, require_sbom=False)
    scan_id = seed(api_database)
    add_high_occurrences(api_database, scan_id)
    with TestClient(app) as client:
        first = client.post(
            path(scan_id), json={"policy_version_id": str(version.policy_version_id)}
        )
        second = client.post(
            path(scan_id), json={"policy_version_id": str(version.policy_version_id)}
        )
        assert first.status_code == second.status_code == 200
        assert first.json() == second.json()
        body = first.json()
        assert body["scan_id"] == str(scan_id) and body["policy_id"] == str(
            version.policy_id
        )
        assert (
            body["policy_version_id"] == str(version.policy_version_id)
            and body["version_number"] == 1
        )
        assert body["outcome"] == "passed" and body["counts"]["HIGH"] == 2
        assert body["rule_snapshot"] == version.rules.model_dump()
        assert len(body["rules"]) == 4 and body["created_at"]
        assert body["policy_name"] == "release" and body["current"] is True
        assert body["latest_policy_version_id"] == str(version.policy_version_id)
        assert body["latest_version_number"] == 1
        assert body["evaluator_version"] == 2 and body["error_code"] is None
        page = client.get(path(scan_id), params={"limit": 1}).json()
        assert page == {"items": [body], "total": 1, "limit": 1, "offset": 0}
        assert client.get(path(scan_id), params={"offset": 1}).json()["items"] == []


@pytest.mark.parametrize(
    "status", ["queued", "running", "failed", "mock", "missing-image"]
)
def test_ineligible_scan_is_409(api_database, status):  # noqa: F811
    version = policy(api_database)
    scan_id = seed(
        api_database,
        status=status if status in {"queued", "running", "failed"} else "completed",
    )
    if status in {"mock", "missing-image"}:
        with api_database.begin() as connection:
            connection.execute(
                update(Scan).values(
                    **(
                        {"scanner_name": None}
                        if status == "mock"
                        else {"image_id": None}
                    )
                )
            )
    with TestClient(app) as client:
        assert (
            client.post(
                path(scan_id),
                json={"policy_version_id": str(version.policy_version_id)},
            ).status_code
            == 409
        )
        assert client.get(path(scan_id)).json()["total"] == 0


@pytest.mark.parametrize("missing", ["scan", "version"])
def test_missing_evaluation_input_is_404(api_database, missing):  # noqa: F811
    version = policy(api_database)
    scan_id = seed(api_database)
    with TestClient(app) as client:
        response = client.post(
            path(uuid4() if missing == "scan" else scan_id),
            json={
                "policy_version_id": str(
                    uuid4() if missing == "version" else version.policy_version_id
                )
            },
        )
        assert response.status_code == 404
        assert client.get(path(uuid4())).status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"policy_version_id": "not-uuid"},
        {"policy_version_id": None},
        {"policy_version_id": str(uuid4()), "latest": True},
    ],
)
def test_explicit_valid_version_is_required(api_database, body):  # noqa: F811
    scan_id = seed(api_database)
    with TestClient(app) as client:
        assert client.post(path(scan_id), json=body).status_code == 422


def test_corrupt_artifact_returns_persisted_safe_error(api_database):  # noqa: F811
    version = policy(api_database)
    scan_id = seed(api_database, outcome=SbomOutcome(parsed(), None))
    with api_database.begin() as connection:
        connection.execute(update(SbomArtifact).values(sha256="0" * 64))
    with TestClient(app) as client:
        response = client.post(
            path(scan_id), json={"policy_version_id": str(version.policy_version_id)}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["outcome"] == "error" and body["error_code"] == "invalid_evidence"
        assert body["rules"] == [] and body["error_details"]
        assert (
            client.post(
                path(scan_id),
                json={"policy_version_id": str(version.policy_version_id)},
            ).json()
            == body
        )
        assert client.get(path(scan_id)).json()["items"] == [body]


def test_list_pagination_is_stable_and_never_loads_artifact_payload(api_database):  # noqa: F811
    version = policy(api_database, require_sbom=False)
    scan_id = seed(api_database)
    ids = []
    with TestClient(app) as client:
        for index in range(3):
            if index:
                with Session(api_database) as session:
                    version = policies.create_policy_version(
                        session,
                        version.policy_id,
                        PolicyRules(**(RULES | {"require_sbom": False})),
                    )
            response = client.post(
                path(scan_id),
                json={"policy_version_id": str(version.policy_version_id)},
            )
            ids.append(response.json()["evaluation_id"])
        with api_database.begin() as connection:
            connection.execute(
                update(Evaluation).values(created_at=datetime(2026, 1, 1, tzinfo=UTC))
            )
        statements = []

        def capture(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement.lower())

        event.listen(api_database, "before_cursor_execute", capture)
        try:
            items = [
                client.get(path(scan_id), params={"limit": 1, "offset": index}).json()[
                    "items"
                ][0]
                for index in range(3)
            ]
        finally:
            event.remove(api_database, "before_cursor_execute", capture)
        assert [item["evaluation_id"] for item in items] == sorted(ids, reverse=True)
        assert all("payload" not in sql and "findings" not in sql for sql in statements)
        for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
            assert client.get(path(scan_id), params=params).status_code == 422


@pytest.mark.usefixtures("unavailable_database")
@pytest.mark.parametrize("method", ["post", "get"])
def test_database_outage_returns_safe_503(method):
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.request(
            method,
            path(uuid4()),
            **(
                {"json": {"policy_version_id": str(uuid4())}}
                if method == "post"
                else {}
            ),
        )
    assert response.status_code == 503
    assert response.json() == {"detail": "Database temporarily unavailable"}


def test_insert_outage_returns_503_and_leaves_no_result(api_database):  # noqa: F811
    version = policy(api_database, require_sbom=False)
    scan_id = seed(api_database)

    def reject(connection, cursor, statement, parameters, context, executemany):
        if "insert into" in statement.lower() and "evaluations" in statement.lower():
            raise SQLAlchemyError("private SQL diagnostics")

    event.listen(api_database, "before_cursor_execute", reject)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            response = client.post(
                path(scan_id),
                json={"policy_version_id": str(version.policy_version_id)},
            )
    finally:
        event.remove(api_database, "before_cursor_execute", reject)
    assert response.status_code == 503
    assert response.json() == {"detail": "Database temporarily unavailable"}
    with Session(api_database) as session:
        assert session.scalar(select(func.count()).select_from(Evaluation)) == 0


def save_result(engine, scan_id, version, outcome, minute, evaluator_version=2):
    failed = outcome == "error"
    evaluation_id = uuid4()
    with Session(engine) as session, session.begin():
        session.add(
            Evaluation(
                id=evaluation_id,
                scan_id=scan_id,
                policy_version_id=version.policy_version_id,
                evaluator_version=evaluator_version,
                created_at=datetime(2026, 1, 1, 0, minute, tzinfo=UTC),
                outcome=outcome,
                counts={},
                rules=[],
                rule_snapshot=version.rules.model_dump(mode="json"),
                error_code="invalid_evidence" if failed else None,
                error_details="Saved failure" if failed else None,
            )
        )
    return str(evaluation_id)


def create(engine, name):
    with Session(engine) as session:
        return policies.create_policy(session, name, PolicyRules(**RULES))


def add_version(engine, first):
    with Session(engine) as session:
        return policies.create_policy_version(
            session, first.policy_id, PolicyRules(**RULES)
        )


def every_page(client, scan_id, limit, **params):
    items = []
    while page := client.get(
        path(scan_id), params={"limit": limit, "offset": len(items), **params}
    ).json()["items"]:
        items += page
    return items


@pytest.mark.parametrize("limit", [1, 100])
def test_leading_order_and_current_marker_cover_every_result(
    api_database,  # noqa: F811
    limit,
):
    scan_id = seed(api_database)
    other_scan = seed(api_database)
    names = {}

    def save(label, version, outcome, minute, evaluator_version=2):
        names[
            save_result(
                api_database, scan_id, version, outcome, minute, evaluator_version
            )
        ] = label

    changed = create(api_database, "changed")
    changed_again = add_version(api_database, changed)
    # Checked only on another scan, so this scan's pass is on an older version.
    changed_later = add_version(api_database, changed)
    save_result(api_database, other_scan, changed_later, "failed", 0)
    failed_older = create(api_database, "e")
    add_version(api_database, failed_older)
    rechecked = create(api_database, "rechecked")
    # Every group is saved after the one it follows, so time alone gives another order.
    save("old-failed", create(api_database, "a"), "failed", 1)
    save("new-failed", create(api_database, "c"), "failed", 2)
    save("failed-older", failed_older, "failed", 3)
    save("error", create(api_database, "b"), "error", 4)
    save("rechecked", rechecked, "nothing_to_check", 5)
    save("changed", changed_again, "passed", 6)
    save("passed-latest", create(api_database, "d"), "passed", 7)
    save("changed-before", changed, "failed", 8)
    save("rechecked-before", rechecked, "passed", 9, evaluator_version=1)

    with TestClient(app) as client:
        leading = every_page(client, scan_id, limit, sort="leading")
        newest = every_page(client, scan_id, limit)
        explicit = every_page(client, scan_id, limit, sort="newest")
    assert [names[item["evaluation_id"]] for item in leading] == [
        "new-failed",
        "old-failed",
        "failed-older",
        "error",
        "rechecked",
        "changed",
        "passed-latest",
        "rechecked-before",
        "changed-before",
    ]
    assert [item["current"] for item in leading] == [True] * 7 + [False] * 2
    assert [names[item["evaluation_id"]] for item in newest] == [
        "rechecked-before",
        "changed-before",
        "passed-latest",
        "changed",
        "rechecked",
        "error",
        "failed-older",
        "new-failed",
        "old-failed",
    ]
    assert newest == explicit
    assert sorted(newest, key=lambda item: item["evaluation_id"]) == sorted(
        leading, key=lambda item: item["evaluation_id"]
    )
    latest = {item["policy_name"]: item["latest_version_number"] for item in newest}
    assert latest == {
        "changed": 3,
        "rechecked": 1,
        "a": 1,
        "b": 1,
        "c": 1,
        "d": 1,
        "e": 2,
    }
    assert {
        item["latest_policy_version_id"]
        for item in newest
        if item["policy_name"] == "changed"
    } == {str(changed_later.policy_version_id)}


def test_new_policy_version_changes_the_next_read_but_not_the_saved_result(
    api_database,  # noqa: F811
):
    first = policy(api_database, require_sbom=False)
    scan_id = seed(api_database)
    request = {"policy_version_id": str(first.policy_version_id)}

    def saved():
        with api_database.connect() as connection:
            return connection.execute(select(Evaluation.__table__)).all()

    with TestClient(app) as client:
        before = client.post(path(scan_id), json=request).json()
        assert before["outcome"] == "passed" and before["latest_version_number"] == 1
        rows = saved()
        second = add_version(api_database, first)
        expected = before | {
            "latest_policy_version_id": str(second.policy_version_id),
            "latest_version_number": 2,
        }
        assert client.get(path(scan_id)).json()["items"] == [expected]
        assert client.post(path(scan_id), json=request).json() == expected
    assert expected["current"] is True
    assert saved() == rows and len(rows) == 1


@pytest.mark.parametrize("limit", [1, 100])
def test_pass_on_an_older_version_leads_a_pass_on_the_newest(
    api_database,  # noqa: F811
    limit,
):
    scan_id = seed(api_database)
    older = create(api_database, "older")
    add_version(api_database, older)
    save_result(api_database, scan_id, older, "passed", 1)
    save_result(api_database, scan_id, create(api_database, "newest"), "passed", 2)
    with TestClient(app) as client:
        items = every_page(client, scan_id, limit, sort="leading")
    assert [
        (item["policy_name"], item["version_number"], item["latest_version_number"])
        for item in items
    ] == [("older", 1, 2), ("newest", 1, 1)]


@pytest.mark.parametrize("sort", ["newest", "leading"])
def test_evaluation_page_is_read_with_one_query(api_database, sort):  # noqa: F811
    scan_id = seed(api_database)
    for name in "abc":
        save_result(api_database, scan_id, create(api_database, name), "passed", 1)
    statements = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement.lower())

    event.listen(api_database, "before_cursor_execute", capture)
    try:
        with TestClient(app) as client:
            page = client.get(path(scan_id), params={"sort": sort}).json()
    finally:
        event.remove(api_database, "before_cursor_execute", capture)
    assert len(page["items"]) == 3
    assert sum("policy_versions" in sql for sql in statements) == 1


def test_checking_an_older_version_does_not_make_it_current(api_database):  # noqa: F811
    first = policy(api_database, require_sbom=False)
    second = add_version(api_database, first)
    scan_id = seed(api_database)
    with TestClient(app) as client:
        for version, current in ((second, True), (first, False)):
            response = client.post(
                path(scan_id),
                json={"policy_version_id": str(version.policy_version_id)},
            )
            assert response.json()["current"] is current


def test_scan_without_packages_reports_nothing_to_check(api_database):  # noqa: F811
    version = policy(api_database, require_sbom=False)
    scan_id = seed(api_database, package_count=0)
    with TestClient(app) as client:
        body = client.post(
            path(scan_id), json={"policy_version_id": str(version.policy_version_id)}
        ).json()
        assert client.get(path(scan_id)).json()["items"] == [body]
    assert body["outcome"] == "nothing_to_check"
    assert body["rules"] == [] and body["error_code"] is None


def test_unknown_evaluation_order_is_rejected(api_database):  # noqa: F811
    scan_id = seed(api_database)
    with TestClient(app) as client:
        response = client.get(path(scan_id), params={"sort": "oldest"})
    assert response.status_code == 422
