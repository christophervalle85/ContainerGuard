from collections.abc import Iterator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from rq import Queue
from rq.job import Job
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.api.schemas import ScanSubmission
from app.jobs import submission as job_submission
from app.main import app
from app.persistence import policies, repository
from app.persistence.database import get_session
from app.persistence.models import Finding, Scan
from app.policies.schemas import PolicyRules
from tests.database_support import isolated_repository_engine
from tests.queue_support import isolated_scan_queue

client = TestClient(app)


@pytest.fixture(autouse=True)
def api_database() -> Iterator[Engine]:
    with isolated_repository_engine() as engine:

        def test_session() -> Iterator[Session]:
            with Session(engine) as session:
                yield session

        previous_overrides = app.dependency_overrides.copy()
        app.dependency_overrides[get_session] = test_session
        try:
            yield engine
        finally:
            app.dependency_overrides.clear()
            app.dependency_overrides.update(previous_overrides)


@pytest.fixture(autouse=True)
def api_queue(monkeypatch):
    with isolated_scan_queue() as (queue, url):
        monkeypatch.setattr(
            job_submission,
            "get_redis_connection",
            lambda: Redis.from_url(url, socket_connect_timeout=5, socket_timeout=5),
        )
        monkeypatch.setattr(
            job_submission,
            "get_scan_queue",
            lambda connection: Queue(
                queue.name, connection=connection, default_timeout=600
            ),
        )
        yield queue


def test_submit_scan_returns_accepted_response() -> None:
    response = client.post(
        "/api/v1/scans",
        json={"image_reference": "docker.io/library/alpine:3.20"},
    )

    assert response.status_code == 202
    body = response.json()
    scan_id = UUID(body["scan_id"])
    assert body["status"] == "queued"
    assert body["status_url"] == f"/api/v1/scans/{scan_id}"


def test_submitted_scan_can_be_retrieved() -> None:
    submitted = client.post(
        "/api/v1/scans",
        json={"image_reference": "docker.io/library/alpine:3.20"},
    )
    assert submitted.status_code == 202
    accepted = submitted.json()

    response = client.get(accepted["status_url"])

    assert response.status_code == 200
    body = response.json()
    assert {key: body[key] for key in ("scan_id", "image_reference", "status")} == {
        "scan_id": accepted["scan_id"],
        "image_reference": "docker.io/library/alpine:3.20",
        "status": "queued",
    }


def test_unknown_scan_returns_not_found() -> None:
    response = client.get("/api/v1/scans/00000000-0000-0000-0000-000000000000")

    assert response.status_code == 404
    assert response.json() == {"detail": "Scan not found"}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"image_reference": ""},
        {"image_reference": "   "},
        {"image_reference": 123},
        {"image_reference": "a" * 513},
    ],
    ids=["missing", "empty", "whitespace", "number", "too-long"],
)
def test_invalid_submission_does_not_create_scan(
    payload: dict, api_database: Engine
) -> None:

    response = client.post("/api/v1/scans", json=payload)

    assert response.status_code == 422
    with Session(api_database) as session:
        assert session.scalar(select(func.count()).select_from(Scan)) == 0
        assert session.scalar(select(func.count()).select_from(Finding)) == 0


def test_scan_history_is_empty_initially() -> None:
    response = client.get("/api/v1/scans")

    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 20, "offset": 0}


def test_scan_history_paginates_newest_first() -> None:
    first = client.post(
        "/api/v1/scans",
        json={"image_reference": "docker.io/library/alpine:3.20"},
    )
    second = client.post(
        "/api/v1/scans",
        json={"image_reference": "docker.io/library/nginx:1.27"},
    )
    assert first.status_code == second.status_code == 202

    page_one = client.get("/api/v1/scans", params={"limit": 1, "offset": 0})
    page_two = client.get("/api/v1/scans", params={"limit": 1, "offset": 1})
    past_end = client.get("/api/v1/scans", params={"limit": 1, "offset": 2})

    for page in [page_one, page_two, past_end]:
        assert page.status_code == 200
        assert page.json()["total"] == 2
        assert page.json()["limit"] == 1

    assert page_one.json()["items"] == [
        {
            "scan_id": second.json()["scan_id"],
            "image_reference": "docker.io/library/nginx:1.27",
            "status": "queued",
        }
    ]
    assert page_two.json()["items"] == [
        {
            "scan_id": first.json()["scan_id"],
            "image_reference": "docker.io/library/alpine:3.20",
            "status": "queued",
        }
    ]
    assert page_one.json()["offset"] == 0
    assert page_two.json()["offset"] == 1
    assert past_end.json()["offset"] == 2
    assert past_end.json()["items"] == []


@pytest.mark.parametrize(
    "params",
    [{"limit": 0}, {"limit": 101}, {"offset": -1}, {"limit": "abc"}],
    ids=["zero-limit", "over-limit", "negative-offset", "noninteger-limit"],
)
def test_scan_history_rejects_invalid_pagination(params: dict) -> None:
    response = client.get("/api/v1/scans", params=params)

    assert response.status_code == 422


@pytest.fixture
def findings_url(api_database: Engine) -> str:
    # Seed a legacy mock record to keep testing retrieval of saved findings.
    with Session(api_database) as session:
        accepted = repository.create_scan(
            session, ScanSubmission(image_reference="docker.io/library/alpine:3.20")
        )
    return f"{accepted.status_url}/findings"


def test_findings_returns_fictional_records(findings_url: str) -> None:
    response = client.get(findings_url)

    assert response.status_code == 200
    body = response.json()
    assert body["mock"] is True
    assert body["total"] == 3
    assert body["limit"] == 20
    assert body["offset"] == 0
    assert [item["vulnerability_id"] for item in body["items"]] == [
        "MOCK-001",
        "MOCK-002",
        "MOCK-003",
    ]
    assert body["items"][2]["fixed_version"] is None


def test_findings_paginates(findings_url: str) -> None:
    response = client.get(findings_url, params={"limit": 1, "offset": 1})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert body["limit"] == 1
    assert body["offset"] == 1
    assert [item["vulnerability_id"] for item in body["items"]] == ["MOCK-002"]

    past_end = client.get(findings_url, params={"offset": 3})
    assert past_end.status_code == 200
    assert past_end.json()["items"] == []
    assert past_end.json()["total"] == 3


@pytest.mark.parametrize(
    ("severity", "expected_ids"),
    [("HIGH", ["MOCK-002"]), ("UNKNOWN", ["MOCK-003"]), ("LOW", [])],
)
def test_findings_filters_before_pagination(
    findings_url: str, severity: str, expected_ids: list[str]
) -> None:
    response = client.get(
        findings_url, params={"severity": severity, "limit": 1, "offset": 0}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == len(expected_ids)
    assert [item["vulnerability_id"] for item in body["items"]] == expected_ids
    assert all(item["severity"] == severity for item in body["items"])


def test_findings_for_unknown_scan_returns_not_found() -> None:
    response = client.get("/api/v1/scans/00000000-0000-0000-0000-000000000000/findings")
    assert response.status_code == 404
    assert response.json() == {"detail": "Scan not found"}


@pytest.mark.parametrize(
    "params",
    [{"severity": "INVALID"}, {"limit": 0}, {"limit": 101}, {"offset": -1}],
)
def test_findings_rejects_invalid_query(findings_url: str, params: dict) -> None:
    response = client.get(findings_url, params=params)
    assert response.status_code == 422


def test_scan_status_contract_defines_all_lifecycle_states() -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schemas = response.json()["components"]["schemas"]

    assert "ScanStatus" in schemas
    assert set(schemas["ScanStatus"]["enum"]) == {
        "queued",
        "running",
        "completed",
        "failed",
    }
    for name in ["ScanRecord", "ScanAccepted"]:
        assert schemas[name]["properties"]["status"]["$ref"] == (
            "#/components/schemas/ScanStatus"
        )


def test_separate_submissions_keep_distinct_records() -> None:
    first = client.post(
        "/api/v1/scans", json={"image_reference": "docker.io/library/alpine:3.20"}
    )
    second = client.post(
        "/api/v1/scans", json={"image_reference": "docker.io/library/nginx:1.27"}
    )
    assert first.status_code == second.status_code == 202
    assert first.json()["scan_id"] != second.json()["scan_id"]
    for submitted, expected_image in [
        (first, "docker.io/library/alpine:3.20"),
        (second, "docker.io/library/nginx:1.27"),
    ]:
        retrieved = client.get(submitted.json()["status_url"])
        assert retrieved.status_code == 200
        assert retrieved.json()["image_reference"] == expected_image


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/scans/{scan_id}",
        "/api/v1/scans/{scan_id}/findings",
        "/api/v1/scans/{scan_id}/packages",
    ],
)
def test_retrieval_contract_documents_not_found(path: str) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    contract = response.json()
    responses = contract["paths"][path]["get"]["responses"]
    assert "404" in responses
    schema = responses["404"]["content"]["application/json"]["schema"]
    assert schema["$ref"] == "#/components/schemas/ErrorResponse"
    error = contract["components"]["schemas"]["ErrorResponse"]
    assert error["properties"]["detail"]["type"] == "string"
    assert "detail" in error["required"]


def test_api_submission_is_committed_to_postgresql(api_database: Engine) -> None:
    response = client.post(
        "/api/v1/scans", json={"image_reference": "docker.io/demo/image:persisted"}
    )
    assert response.status_code == 202
    scan_id = UUID(response.json()["scan_id"])
    with Session(api_database) as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        assert scan.submitted_reference == "docker.io/demo/image:persisted"
        assert (
            session.scalar(
                select(func.count())
                .select_from(Finding)
                .where(Finding.scan_id == scan_id)
            )
            == 0
        )
        assert scan.status == "queued"
        assert scan.scanner_name == "trivy"


def test_api_retrieves_a_scan_created_outside_the_api(api_database: Engine) -> None:
    scan_id = uuid4()
    with Session(api_database) as session, session.begin():
        session.add(
            Scan(id=scan_id, submitted_reference="demo/image:stored", status="failed")
        )
    response = client.get(f"/api/v1/scans/{scan_id}")
    assert response.status_code == 200
    body = response.json()
    assert {key: body[key] for key in ("scan_id", "image_reference", "status")} == {
        "scan_id": str(scan_id),
        "image_reference": "demo/image:stored",
        "status": "failed",
    }


@pytest.mark.parametrize("status", ["queued", "running", "completed", "failed"])
def test_empty_real_scan_findings_are_not_labelled_mock(
    api_database: Engine, status: str
) -> None:
    scan_id = uuid4()
    with Session(api_database) as session, session.begin():
        session.add(
            Scan(
                id=scan_id,
                submitted_reference="docker.io/library/alpine:3.20",
                status=status,
                scanner_name="trivy",
            )
        )
    response = client.get(f"/api/v1/scans/{scan_id}/findings")
    assert response.status_code == 200
    assert response.json() == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
        "mock": False,
    }


def test_real_saved_findings_and_empty_filtered_pages_are_not_mock(
    api_database: Engine,
) -> None:
    from pathlib import Path

    from app.api.schemas import ScanSubmission
    from app.persistence import repository
    from app.scanning.trivy.parser import (
        ParsedScanMetadata,
        load_trivy_report,
        parse_trivy_findings,
    )

    digest = "sha256:" + "a" * 64
    pinned = f"docker.io/library/alpine@{digest}"
    fixture = Path(__file__).parent / "fixtures" / "trivy" / "findings.json"
    findings = parse_trivy_findings(load_trivy_report(fixture.read_text()))
    metadata = ParsedScanMetadata(
        pinned, digest, "linux/amd64", "0.75.0", 3, None, None, False
    )
    with Session(api_database) as session:
        scan_id = repository.start_trivy_scan(
            session, ScanSubmission(image_reference="docker.io/library/alpine:3.20")
        )
        repository.complete_trivy_scan(session, scan_id, pinned, metadata, findings)
    url = f"/api/v1/scans/{scan_id}/findings"
    response = client.get(url)
    assert response.status_code == 200
    body = response.json()
    assert body["mock"] is False
    assert body["total"] == 3
    assert body["items"][0]["package_name"] == "demo-library-a"
    assert body["items"][0]["severity"] == "CRITICAL"
    assert body["items"][2]["fixed_version"] is None
    for params in ({"severity": "LOW"}, {"offset": 100}):
        empty = client.get(url, params=params)
        assert empty.status_code == 200
        assert empty.json()["items"] == []
        assert empty.json()["mock"] is False


def test_openapi_allows_both_values_for_findings_mock_flag() -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    flag = response.json()["components"]["schemas"]["FindingPage"]["properties"]["mock"]
    assert flag["type"] == "boolean"
    assert "const" not in flag
    assert "enum" not in flag


def test_post_dispatches_the_committed_scan_without_running_trivy(
    api_database, api_queue, monkeypatch
):
    from app.scanning import workflow

    original_enqueue = job_submission.enqueue_scan

    def observe_then_enqueue(scan_id):
        with Session(api_database) as observer:
            stored = observer.get(Scan, scan_id)
            assert stored is not None
            assert stored.status == "queued"
        return original_enqueue(scan_id)

    def unexpected_scanner(submission):
        raise AssertionError("POST must not run Trivy in the API process")

    monkeypatch.setattr(job_submission, "enqueue_scan", observe_then_enqueue)
    monkeypatch.setattr(workflow, "collect_trivy_result", unexpected_scanner)
    response = client.post(
        "/api/v1/scans", json={"image_reference": "docker.io/library/alpine:3.20"}
    )
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    job = Job.fetch(scan_id, connection=api_queue.connection)
    assert job.func_name == "app.jobs.tasks.run_scan"
    assert job.args == (scan_id,)
    assert api_queue.job_ids == [scan_id]


def test_queue_unavailable_returns_safe_503_and_saves_failure(
    api_database, api_queue, monkeypatch
):
    monkeypatch.setattr(
        job_submission,
        "get_redis_connection",
        lambda: Redis.from_url(
            "redis://:private_test_password@127.0.0.1:1/0",
            socket_connect_timeout=1,
            socket_timeout=1,
            retry=Retry(NoBackoff(), 0),
        ),
    )
    response = client.post(
        "/api/v1/scans", json={"image_reference": "docker.io/library/alpine:3.20"}
    )
    assert response.status_code == 503
    assert response.json() == {"detail": "Scan queue temporarily unavailable"}
    assert "private_test_password" not in response.text
    assert api_queue.count == 0
    with Session(api_database) as observer:
        stored = observer.scalars(select(Scan)).one()
        assert stored.status == "failed"
        assert stored.error_details.startswith("enqueue_failed: ")
        assert stored.completed_at is not None
        assert observer.scalar(select(func.count()).select_from(Finding)) == 0


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/scans",
        "/api/v1/scans/{id}/findings",
        "/api/v1/scans/{id}/packages",
        "/api/v1/scans/{id}/evaluations",
        "/api/v1/policies",
        "/api/v1/policies/{id}/versions",
    ],
)
def test_every_list_limits_its_offset_to_the_database_range(
    api_database: Engine, path: str
) -> None:
    with Session(api_database) as session:
        if "policies" in path:
            rules = PolicyRules(
                max_critical=0,
                max_high=0,
                require_sbom=False,
                unknown_severity_action="fail",
            )
            parent = policies.create_policy(session, "release", rules).policy_id
        else:
            submission = ScanSubmission(image_reference="docker.io/library/alpine:3.20")
            parent = repository.create_scan(session, submission).scan_id
    url = path.format(id=parent)
    largest = client.get(url, params={"offset": 2**31 - 1})
    assert largest.status_code == 200
    assert largest.json()["items"] == [] and largest.json()["offset"] == 2**31 - 1
    for offset in (2**31, 2**63, 10**30, -1):
        assert client.get(url, params={"offset": offset}).status_code == 422
