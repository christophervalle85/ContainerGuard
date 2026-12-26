from collections import Counter
from itertools import product
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.api.schemas import ScanSubmission, Severity
from app.main import app
from app.persistence import repository
from app.persistence.models import Finding, Scan
from tests.test_sbom_api import api_database  # noqa: F401

SEVERITIES = [severity.value for severity in Severity]


def seed(engine, rows, status="completed"):
    """Save findings given as (name, severity) with optional changes."""
    scan_id = uuid4()
    with Session(engine) as session, session.begin():
        session.add(
            Scan(
                id=scan_id,
                submitted_reference="docker.io/library/alpine:3.20.0",
                status=status,
                scanner_name="trivy",
            )
        )
        session.flush()
        for position, (name, severity, *changes) in enumerate(rows):
            values = dict(
                scan_id=scan_id,
                vulnerability_id=f"CVE-{position:04}",
                package_name=name,
                package_type="debian",
                target="debian",
                installed_version="1.0",
                fixed_version=None,
                severity=severity,
                title="Fixture finding",
                occurrence_order=position,
            )
            session.add(Finding(**(values | (changes[0] if changes else {}))))
    return scan_id


def get(scan_id, resource="packages", **params):
    with TestClient(app) as client:
        response = client.get(f"/api/v1/scans/{scan_id}/{resource}", params=params)
    assert response.status_code == 200
    return response.json()


def counts(**values):
    return dict.fromkeys(SEVERITIES, 0) | values


def names(page):
    return [item["package_name"] for item in page["items"]]


def test_copies_share_a_group_and_keep_their_versions_and_locations(
    api_database,  # noqa: F811
):
    python = {"package_type": "python-pkg", "installed_version": "2.0"}
    scan_id = seed(
        api_database,
        [
            ("wheel", "HIGH", python | {"fixed_version": "2.1", "package_path": "b"}),
            ("wheel", "HIGH", python | {"fixed_version": "2.1", "package_path": "a"}),
            ("wheel", "LOW", python | {"package_path": "a"}),
            ("wheel", "LOW", {"fixed_version": "1.9"}),
            ("wheel", "LOW", {"fixed_version": "1.10"}),
            ("wheel", "LOW", {"fixed_version": "1.10"}),
            ("wheel", "LOW", {"installed_version": "3.0"}),
        ],
    )
    page = get(scan_id)
    assert page == {
        "items": [
            {
                "package_type": "python-pkg",
                "package_name": "wheel",
                "installed_version": "2.0",
                "counts": counts(HIGH=2, LOW=1),
                "total": 3,
                "with_fix": 2,
                "fix_versions": ["2.1"],
                "fixed_version": "2.1",
                "locations": ["a", "b"],
            },
            {
                "package_type": "debian",
                "package_name": "wheel",
                "installed_version": "1.0",
                "counts": counts(LOW=3),
                "total": 3,
                "with_fix": 3,
                "fix_versions": ["1.10", "1.9"],
                "fixed_version": None,
                "locations": [],
            },
            {
                "package_type": "debian",
                "package_name": "wheel",
                "installed_version": "3.0",
                "counts": counts(LOW=1),
                "total": 1,
                "with_fix": 0,
                "fix_versions": [],
                "fixed_version": None,
                "locations": [],
            },
        ],
        "total": 3,
        "limit": 20,
        "offset": 0,
        "facets": {"counts": counts(HIGH=2, LOW=5), "total": 7, "with_fix": 5},
        "mock": False,
    }


def test_packages_are_ordered_by_severity_counts_then_bytes(
    api_database,  # noqa: F811
):
    scan_id = seed(
        api_database,
        [
            ("unknown", "UNKNOWN"),
            ("low", "LOW"),
            # Under a language's own sorting rules, apt comes before Zlib.
            ("apt", "MEDIUM"),
            ("Zlib", "MEDIUM"),
            ("zlib", "MEDIUM", {"installed_version": "1.a"}),
            ("zlib", "MEDIUM", {"installed_version": "1.B"}),
            ("zlib", "MEDIUM", {"installed_version": "1.B", "package_type": "Z"}),
            ("one-high", "HIGH"),
            ("two-high", "HIGH"),
            ("two-high", "HIGH"),
            ("critical", "CRITICAL"),
            ("critical-and-low", "CRITICAL"),
            ("critical-and-low", "LOW"),
        ],
    )
    page = get(scan_id)
    assert [
        (item["package_name"], item["installed_version"], item["package_type"])
        for item in page["items"]
    ] == [
        ("critical-and-low", "1.0", "debian"),
        ("critical", "1.0", "debian"),
        ("two-high", "1.0", "debian"),
        ("one-high", "1.0", "debian"),
        ("Zlib", "1.0", "debian"),
        ("apt", "1.0", "debian"),
        ("zlib", "1.B", "Z"),
        ("zlib", "1.B", "debian"),
        ("zlib", "1.a", "debian"),
        ("low", "1.0", "debian"),
        ("unknown", "1.0", "debian"),
    ]


def test_paging_covers_every_package_once(api_database):  # noqa: F811
    scan_id = seed(api_database, [(f"library-{n}", "HIGH") for n in range(7)])
    pages = [get(scan_id, limit=3, offset=offset) for offset in (0, 3, 6, 9)]
    assert [name for page in pages for name in names(page)] == [
        f"library-{n}" for n in range(7)
    ]
    assert {page["total"] for page in pages} == {7}
    assert pages[3]["items"] == [] and pages[3]["facets"]["total"] == 7
    assert (pages[1]["limit"], pages[1]["offset"]) == (3, 3)


def test_filters_and_facets_agree_with_the_saved_findings(api_database):  # noqa: F811
    rows = [
        (name, severity, {"fixed_version": fix, "package_path": path})
        for index, (name, severity) in enumerate(product("abcd", SEVERITIES))
        for fix, path in [("2.0", "x"), (None, "y"), ("3.0", None)][: index % 4]
    ]
    scan_id = seed(api_database, rows)

    def matching(severity, has_fix):
        return [
            row
            for row in rows
            if severity in (None, row[1])
            and has_fix in (None, row[2]["fixed_version"] is not None)
        ]

    for severity, has_fix in product([None, *SEVERITIES], [None, True, False]):
        params = {"severity": severity, "has_fix": has_fix}
        page = get(scan_id, **{k: v for k, v in params.items() if v is not None})
        expected = matching(severity, has_fix)
        assert page["total"] == len({row[0] for row in expected})
        assert set(names(page)) == {row[0] for row in expected}
        for item in page["items"]:
            own = [row for row in expected if row[0] == item["package_name"]]
            fixes = [row[2]["fixed_version"] for row in own if row[2]["fixed_version"]]
            paths = {row[2]["package_path"] for row in own} - {None}
            assert item["counts"] == counts(**Counter(row[1] for row in own))
            assert item["total"] == len(own) and item["with_fix"] == len(fixes)
            assert item["fix_versions"] == sorted(set(fixes))
            assert item["fixed_version"] == (fixes[0] if len(set(fixes)) == 1 else None)
            assert item["locations"] == sorted(paths)
        any_severity = matching(None, has_fix)
        assert page["facets"] == {
            "counts": counts(**Counter(row[1] for row in any_severity)),
            "total": len(any_severity),
            "with_fix": len(matching(severity, True)),
        }


def test_packages_are_grouped_and_paged_in_sql(api_database):  # noqa: F811
    scan_id = seed(api_database, [("a", "HIGH"), ("b", "HIGH")])
    statements = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement.lower())

    event.listen(api_database, "before_cursor_execute", capture)
    try:
        assert len(get(scan_id, limit=1)["items"]) == 1
    finally:
        event.remove(api_database, "before_cursor_execute", capture)
    assert any("group by" in sql and "limit" in sql for sql in statements)
    assert not any("findings.title" in sql for sql in statements)


@pytest.mark.parametrize("status", ["queued", "running", "failed", "completed"])
def test_scan_without_findings_has_an_empty_package_page(
    api_database,  # noqa: F811
    status,
):
    seed(api_database, [("other-scan", "HIGH")])
    assert get(seed(api_database, [], status)) == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
        "facets": {"counts": counts(), "total": 0, "with_fix": 0},
        "mock": False,
    }


def test_fictional_packages_are_labelled(api_database):  # noqa: F811
    with Session(api_database) as session:
        accepted = repository.create_scan(
            session, ScanSubmission(image_reference="docker.io/library/alpine:3.20")
        )
    page = get(accepted.scan_id)
    assert page["mock"] is True and page["total"] == 3
    assert {item["package_type"] for item in page["items"]} == {"mock"}


@pytest.mark.parametrize(
    "params",
    [
        {"severity": "high"},
        {"has_fix": "maybe"},
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
    ],
)
def test_packages_reject_invalid_queries(api_database, params):  # noqa: F811
    scan_id = seed(api_database, [])
    with TestClient(app) as client:
        response = client.get(f"/api/v1/scans/{scan_id}/packages", params=params)
    assert response.status_code == 422


def test_packages_of_an_unknown_scan_are_404(api_database):  # noqa: F811
    with TestClient(app) as client:
        response = client.get(f"/api/v1/scans/{uuid4()}/packages")
    assert response.status_code == 404
    assert response.json() == {"detail": "Scan not found"}


def found(page):
    return [item["vulnerability_id"] for item in page["items"]]


def test_findings_can_be_limited_to_one_package(api_database):  # noqa: F811
    scan_id = seed(
        api_database,
        [
            ("wheel", "HIGH"),
            ("wheel", "LOW", {"fixed_version": "2.0"}),
            ("wheel", "HIGH", {"installed_version": "2.0"}),
            ("wheel", "HIGH", {"package_type": "python-pkg"}),
            ("wheels", "HIGH"),
        ],
    )
    package = {
        "package_type": "debian",
        "package_name": "wheel",
        "installed_version": "1.0",
    }
    page = get(scan_id, "findings", **package, limit=1)
    assert found(page) == ["CVE-0000"] and page["total"] == 2
    assert page["items"][0]["package_type"] == "debian"
    assert found(get(scan_id, "findings", **package, has_fix=True)) == ["CVE-0001"]
    assert found(get(scan_id, "findings", **package, has_fix=False)) == ["CVE-0000"]
    assert found(get(scan_id, "findings", package_type="python-pkg")) == ["CVE-0003"]
    assert found(get(scan_id, "findings", installed_version="2.0")) == ["CVE-0002"]
    assert get(scan_id, "findings", package_name="WHEEL")["total"] == 0


def test_findings_severity_order_is_stable_and_report_order_is_the_default(
    api_database,  # noqa: F811
):
    fixed = {"fixed_version": "2.0"}
    rows = [
        ("a", "UNKNOWN", {"vulnerability_id": "V0"}),
        ("a", "LOW", {"vulnerability_id": "V1"}),
        ("a", "HIGH", {"vulnerability_id": "V3", "package_path": "b"}),
        ("a", "HIGH", {"vulnerability_id": "V3", "package_path": "a"}),
        ("a", "HIGH", {"vulnerability_id": "V3", "package_path": "a", "title": "2nd"}),
        ("a", "HIGH", {"vulnerability_id": "V2"}),
        ("a", "HIGH", {"vulnerability_id": "V9"} | fixed),
        ("a", "MEDIUM", {"vulnerability_id": "v1"}),
        ("a", "MEDIUM", {"vulnerability_id": "V8"}),
        ("a", "CRITICAL", {"vulnerability_id": "V7"}),
    ]
    scan_id = seed(api_database, rows)
    whole = get(scan_id, "findings", sort="severity")["items"]
    assert [
        (item["vulnerability_id"], item["package_path"], item["title"][:3])
        for item in whole
    ] == [
        ("V7", None, "Fix"),
        ("V9", None, "Fix"),
        ("V2", None, "Fix"),
        ("V3", "a", "Fix"),
        ("V3", "a", "2nd"),
        ("V3", "b", "Fix"),
        ("V8", None, "Fix"),
        ("v1", None, "Fix"),
        ("V1", None, "Fix"),
        ("V0", None, "Fix"),
    ]
    paged = [
        get(scan_id, "findings", sort="severity", limit=1, offset=offset)["items"][0]
        for offset in range(len(rows))
    ]
    assert paged == whole
    in_report_order = [row[2]["vulnerability_id"] for row in rows]
    assert found(get(scan_id, "findings")) == in_report_order
    assert found(get(scan_id, "findings", sort="report")) == in_report_order


@pytest.mark.parametrize("field", ["package_type", "package_name", "installed_version"])
@pytest.mark.parametrize("value", ["\x00", "wheel\x00", "", "a" * 1025])
def test_unusable_package_filters_are_422(api_database, field, value):  # noqa: F811
    scan_id = seed(api_database, [("wheel", "HIGH")])
    with TestClient(app) as client:
        response = client.get(
            f"/api/v1/scans/{scan_id}/findings", params={field: value}
        )
    assert response.status_code == 422


def test_longest_package_filter_and_unusual_names_are_accepted(
    api_database,  # noqa: F811
):
    name = "@scope/näme\n'%_;--"
    scan_id = seed(api_database, [(name, "HIGH"), ("a" * 1024, "HIGH")])
    assert found(get(scan_id, "findings", package_name=name)) == ["CVE-0000"]
    assert found(get(scan_id, "findings", package_name="a" * 1024)) == ["CVE-0001"]


@pytest.mark.parametrize("params", [{"sort": "newest"}, {"has_fix": "maybe"}])
def test_findings_reject_unknown_order_and_fix_filter(
    api_database,  # noqa: F811
    params,
):
    scan_id = seed(api_database, [])
    with TestClient(app) as client:
        response = client.get(f"/api/v1/scans/{scan_id}/findings", params=params)
    assert response.status_code == 422
