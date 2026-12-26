import json
from importlib import import_module
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "trivy" / "no_findings.json"


def test_load_image_report_preserves_metadata_and_zero_findings() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    assert report["ArtifactName"] == "docker.io/library/alpine:3.20"
    assert report["Trivy"]["Version"] == "0.75.0"
    assert report["Metadata"]["OS"]["EOSL"] is True
    assert report["Metadata"]["ImageConfig"] == {"architecture": "amd64", "os": "linux"}
    assert len(report["Results"]) == 1
    assert report["Results"][0]["Packages"]
    assert report["Results"][0].get("Vulnerabilities", []) == []


def test_load_report_allows_an_omitted_empty_results_list() -> None:
    parser = import_module("app.scanning.trivy.parser")
    raw = json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image"})
    assert parser.load_trivy_report(raw)["Results"] == []


def test_load_report_rejects_invalid_json() -> None:
    parser = import_module("app.scanning.trivy.parser")
    with pytest.raises(ValueError):
        parser.load_trivy_report("{not valid JSON")


@pytest.mark.parametrize(
    "report",
    [
        [],
        {"SchemaVersion": 99, "ArtifactType": "container_image"},
        {"SchemaVersion": 2, "ArtifactType": "filesystem"},
        {"SchemaVersion": 2, "ArtifactType": "container_image", "Results": None},
        {"SchemaVersion": 2, "ArtifactType": "container_image", "Results": {}},
        {"SchemaVersion": 2, "ArtifactType": "container_image", "Results": "bad"},
        {"SchemaVersion": 2, "ArtifactType": "container_image", "Results": [None]},
    ],
    ids=[
        "root-array",
        "schema-version",
        "artifact-type",
        "null-results",
        "object-results",
        "string-results",
        "invalid-target",
    ],
)
def test_load_report_rejects_unsupported_structure(report: object) -> None:
    parser = import_module("app.scanning.trivy.parser")
    with pytest.raises(ValueError):
        parser.load_trivy_report(json.dumps(report))


def test_parse_findings_returns_empty_list_for_a_successful_zero_finding_report() -> (
    None
):
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    assert parser.parse_trivy_findings(report) == []


def test_parse_findings_preserves_distinct_packages_and_targets() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report((FIXTURE.parent / "findings.json").read_text())
    findings = parser.parse_trivy_findings(report)
    assert [vars(finding) for finding in findings] == [
        {
            "vulnerability_id": "FIXTURE-001",
            "package_name": "demo-library-a",
            "package_type": "alpine",
            "target": "demo/image:fixture (alpine fixture)",
            "installed_version": "1.0",
            "fixed_version": "1.1",
            "severity": "CRITICAL",
            "title": "Fictional parser finding",
            "package_path": None,
            "reference_url": None,
            "occurrence_order": 0,
        },
        {
            "vulnerability_id": "FIXTURE-001",
            "package_name": "demo-library-b",
            "package_type": "alpine",
            "target": "demo/image:fixture (alpine fixture)",
            "installed_version": "2.0",
            "fixed_version": None,
            "severity": "HIGH",
            "title": "Fictional finding in another package",
            "package_path": None,
            "reference_url": None,
            "occurrence_order": 1,
        },
        {
            "vulnerability_id": "FIXTURE-001",
            "package_name": "demo-library-a",
            "package_type": "python-pkg",
            "target": "/demo/requirements.txt",
            "installed_version": "1.0",
            "fixed_version": None,
            "severity": "UNKNOWN",
            "title": "FIXTURE-001",
            "package_path": "demo/site-packages/METADATA",
            "reference_url": None,
            "occurrence_order": 2,
        },
    ]


@pytest.mark.parametrize("fixed_version", [None, "", "   "])
def test_parse_findings_normalizes_empty_fixed_version(fixed_version: object) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report((FIXTURE.parent / "findings.json").read_text())
    report["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = fixed_version
    assert parser.parse_trivy_findings(report)[0].fixed_version is None


def test_parse_findings_preserves_unrecognized_severity_as_unknown() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report((FIXTURE.parent / "findings.json").read_text())
    report["Results"][0]["Vulnerabilities"][0]["Severity"] = "UNRATED"
    assert parser.parse_trivy_findings(report)[0].severity == "UNKNOWN"


@pytest.mark.parametrize("vulnerabilities", [None, {}, "bad"])
def test_parse_findings_rejects_malformed_vulnerability_lists(
    vulnerabilities: object,
) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Results"][0]["Vulnerabilities"] = vulnerabilities
    with pytest.raises(ValueError):
        parser.parse_trivy_findings(report)


def test_parse_findings_rejects_a_nonobject_vulnerability() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Results"][0]["Vulnerabilities"] = [None]
    with pytest.raises(ValueError):
        parser.parse_trivy_findings(report)


@pytest.mark.parametrize(
    ("location", "field"),
    [
        ("finding", "VulnerabilityID"),
        ("finding", "PkgName"),
        ("finding", "InstalledVersion"),
        ("result", "Target"),
        ("result", "Type"),
    ],
)
def test_parse_findings_rejects_missing_occurrence_identity(
    location: str, field: str
) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report((FIXTURE.parent / "findings.json").read_text())
    result = report["Results"][0]
    record = result["Vulnerabilities"][0] if location == "finding" else result
    del record[field]
    with pytest.raises(ValueError):
        parser.parse_trivy_findings(report)


def test_parse_metadata_uses_registry_digest_instead_of_image_id() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Metadata"]["ImageID"] = "sha256:" + "b" * 64
    metadata = parser.parse_trivy_metadata(report)
    assert metadata.image_reference == (
        "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
    )
    assert metadata.reported_digest == (
        "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
    )
    assert metadata.platform == "linux/amd64"
    assert metadata.scanner_version == "0.75.0"


@pytest.mark.parametrize("field", ["Metadata", "ImageConfig", "Trivy"])
def test_parse_metadata_rejects_missing_objects(field: str) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    if field == "ImageConfig":
        report["Metadata"][field] = None
    else:
        report[field] = None
    with pytest.raises(ValueError):
        parser.parse_trivy_metadata(report)


@pytest.mark.parametrize(
    "repo_digests",
    [
        [],
        "alpine@sha256:" + "a" * 64,
        ["alpine@sha256:short"],
        ["@sha256:" + "a" * 64],
        ["alpine@sha256:" + "a" * 64, "alpine@sha256:" + "b" * 64],
    ],
    ids=["missing", "wrong-type", "invalid-hash", "missing-repository", "ambiguous"],
)
def test_parse_metadata_rejects_missing_invalid_or_ambiguous_digest(
    repo_digests: object,
) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Metadata"]["RepoDigests"] = repo_digests
    with pytest.raises(ValueError):
        parser.parse_trivy_metadata(report)


@pytest.mark.parametrize(
    "config",
    [
        {"os": "linux", "architecture": "arm64"},
        {"os": "windows", "architecture": "amd64"},
        {"os": "linux", "architecture": "amd64", "variant": "v3"},
    ],
)
def test_parse_metadata_rejects_unsupported_platform(config: dict) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Metadata"]["ImageConfig"] = config
    with pytest.raises(ValueError):
        parser.parse_trivy_metadata(report)


def test_parse_metadata_rejects_missing_scanner_version() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Trivy"] = {}
    with pytest.raises(ValueError):
        parser.parse_trivy_metadata(report)


def finding_with_url(value):
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report((FIXTURE.parent / "findings.json").read_text())
    report["Results"][0]["Vulnerabilities"][0]["PrimaryURL"] = value
    return parser.parse_trivy_findings(report)[0]


@pytest.mark.parametrize(
    "url",
    [
        "https://avd.aquasec.com/nvd/cve-2019-3462",
        "https://example.org:8443/a?b=c&d=%20#e",
        "https://[2001:db8::1]/advisory",
        "https://example.org/" + "a" * (2048 - 20),
    ],
)
def test_parse_findings_keeps_a_plain_https_link(url: str) -> None:
    assert finding_with_url(url).reference_url == url


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        42,
        ["https://example.org/"],
        "https://[bad",
        "https://example.org:port/",
        "https://nvd.nist.gov@evil.example/",
        "https://user:password@example.org/",
        "https://@example.org/",
        "https:///x",
        "https://:443/",
        "https:example.org",
        "http://example.org/",
        "javascript:alert(1)",
        "//example.org/",
        "https://example.org/\x00",
        "https://example.org/\n",
        "https://example.org/a b",
        " https://example.org/",
        "https://example.org\\@evil.example/",
        "https://ex\u00e4mple.org/",
        "https://example.org/\u202e",
        "https://example.org/\ud800",
        "https://example.org/" + "a" * (2049 - 20),
    ],
)
def test_parse_findings_drops_an_unusable_link_and_keeps_the_finding(
    value: object,
) -> None:
    finding = finding_with_url(value)
    assert finding.reference_url is None
    assert finding.vulnerability_id == "FIXTURE-001"


def metadata_with(**changes):
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Metadata"].update(changes)
    return parser.parse_trivy_metadata(report)


def test_parse_metadata_reads_packages_and_operating_system() -> None:
    metadata = metadata_with()
    assert metadata.package_count == 2
    assert (metadata.os_family, metadata.os_version) == ("alpine", "3.20.10")
    assert metadata.os_support_ended is True


@pytest.mark.parametrize("system", [None, {}])
def test_parse_metadata_without_an_operating_system(system: object) -> None:
    metadata = metadata_with(OS=system)
    assert (metadata.os_family, metadata.os_version) == (None, None)
    assert metadata.os_support_ended is False


def test_parse_metadata_reads_a_missing_support_flag_as_not_ended() -> None:
    metadata = metadata_with(OS={"Family": "debian", "Name": "13.1"})
    assert (metadata.os_family, metadata.os_version) == ("debian", "13.1")
    assert metadata.os_support_ended is False


@pytest.mark.parametrize("flag", ["true", "", 1, 0, None, []])
def test_parse_metadata_does_not_guess_an_unusable_support_flag(flag: object) -> None:
    metadata = metadata_with(OS={"Family": "debian", "Name": "9.8", "EOSL": flag})
    assert metadata.os_support_ended is None
    assert metadata.os_family == "debian"


@pytest.mark.parametrize("field", ["Family", "Name"])
@pytest.mark.parametrize(
    "value",
    ["9.8\x00", "9\n8", "a" * 65, "a" * 10_000, "\u202e8.9", "\ud800", " ", 9.8, {}],
)
def test_parse_metadata_drops_unusable_system_text_but_keeps_the_warning(
    field: str, value: object
) -> None:
    system = {"Family": "debian", "Name": "9.8", "EOSL": True, field: value}
    metadata = metadata_with(OS=system)
    assert metadata.os_support_ended is True
    kept = {"Family": metadata.os_family, "Name": metadata.os_version}
    assert kept.pop(field) is None
    assert list(kept.values()) == [next(v for k, v in system.items() if k in kept)]


@pytest.mark.parametrize("system", ["debian", [], 9, True])
def test_parse_metadata_rejects_a_nonobject_operating_system(system: object) -> None:
    with pytest.raises(ValueError):
        metadata_with(OS=system)


def test_package_count_covers_every_result_and_a_missing_list_is_zero() -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Results"] += [{"Packages": [{}, {}, {}]}, {}]
    assert parser.parse_trivy_metadata(report).package_count == 5
    report["Results"] = []
    assert parser.parse_trivy_metadata(report).package_count == 0


@pytest.mark.parametrize("packages", [None, {}, "bad", 3, [None], [{}, "bad"]])
def test_parse_metadata_rejects_malformed_package_lists(packages: object) -> None:
    parser = import_module("app.scanning.trivy.parser")
    report = parser.load_trivy_report(FIXTURE.read_text())
    report["Results"][0]["Packages"] = packages
    with pytest.raises(ValueError):
        parser.parse_trivy_metadata(report)
