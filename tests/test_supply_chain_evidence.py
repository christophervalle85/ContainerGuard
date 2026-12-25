import json
import os
import re
import shlex
from itertools import takewhile
from pathlib import Path

import pytest

from scripts.releases.supply_chain import evidence
from tests import test_release_disclosure

scanner = test_release_disclosure.scanner


def document(tmp_path, value=None, raw=None):
    path = tmp_path / "native.json"
    path.write_bytes(
        raw if raw is not None else json.dumps(value or {"public": "fixture"}).encode()
    )
    return path


def test_exact_bytes_hashed_scanned_and_preserved(tmp_path, scanner):
    import hashlib

    from scripts.releases.supply_chain import evidence

    path = document(tmp_path, raw=b'{ "public": "fixture" }\n')
    raw = path.read_bytes()
    summary = evidence.check_disclosure([path], tmp_path / "audit.json")
    assert not summary["blocked"]
    assert summary["documents"] == [
        {"size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    ]
    assert path.read_bytes() == raw
    assert str(tmp_path) not in json.dumps(summary)


@pytest.mark.parametrize(
    "value,category",
    [
        ({"source": "https://user:secret@example.com/repo"}, "credential-url"),
        ({"source": "git://10.0.0.1/repo"}, "private-source-url"),
        ({"source": "http://localhost/repo"}, "private-source-url"),
        ({"file": "/Users/alice/private/file"}, "user-home-path"),
        ({"file": "/home/alice/.ssh/id_rsa"}, "user-home-path"),
        ({"file": "/root/.ssh/id_rsa"}, "user-home-path"),
        ({"file": "C:\\Users\\alice\\private"}, "user-home-path"),
        ({"source": "http://127.1/repo"}, "private-source-url"),
        ({"environment": "SAMPLE=value"}, "runtime-environment"),
        ({"environment": {"PASSWORD": "private value"}}, "runtime-environment"),
    ],
)
def test_privacy_failure_has_only_safe_categories(tmp_path, scanner, value, category):
    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence

    path = document(tmp_path, value)
    output = tmp_path / "audit.json"
    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure([path], output)
    summary = json.loads(output.read_text())
    assert category in summary["categories"]
    assert summary["blocked"]
    assert all(
        marker not in output.read_text()
        for marker in ("alice", "PASSWORD", "secret", "10.0.0.1")
    )


@pytest.mark.parametrize(
    "kind", ["symlink", "fifo", "duplicate", "oversize", "duplicate-key"]
)
def test_unsafe_or_unbounded_inputs_fail_without_summary(tmp_path, scanner, kind):
    from scripts.releases.supply_chain import evidence

    path = document(tmp_path)
    paths = [path]
    if kind == "symlink":
        link = tmp_path / "link.json"
        link.symlink_to(path)
        paths = [link]
    elif kind == "fifo":
        fifo = tmp_path / "pipe.json"
        os.mkfifo(fifo)
        paths = [fifo]
    elif kind == "duplicate":
        paths.append(path)
    elif kind == "oversize":
        path.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    else:
        path.write_bytes(b'{"a": 1, "a": 2}')
    output = tmp_path / "audit.json"
    output.write_text('{"blocked": false}')
    with pytest.raises(ValueError):
        evidence.check_disclosure(paths, output)
    assert not output.exists()


def test_missing_detector_fails_closed(tmp_path, monkeypatch):
    from scripts.releases import disclosure
    from scripts.releases.supply_chain import evidence

    monkeypatch.setattr(disclosure.shutil, "which", lambda name: None)
    with pytest.raises(ValueError):
        evidence.check_disclosure([document(tmp_path)], tmp_path / "audit.json")


def test_exact_url_allowance_never_bypasses_credentials(tmp_path, scanner):
    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence

    url = "https://user:secret@127.0.0.1/fixture"
    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure(
            [document(tmp_path, {"source": url})],
            tmp_path / "audit.json",
            allowed_source_urls=frozenset({url}),
        )


def test_real_pinned_detector_clean_and_generated_secret(tmp_path, monkeypatch):
    import secrets

    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence

    executable = os.environ.get("RELEASE_GITLEAKS")
    if not executable:
        pytest.skip("Pinned real detector requires RELEASE_GITLEAKS")
    monkeypatch.setenv(
        "PATH", str(Path(executable).parent) + os.pathsep + os.environ["PATH"]
    )
    path = document(tmp_path)
    assert not evidence.check_disclosure([path], tmp_path / "audit.json")["blocked"]
    token = "ghp_" + secrets.token_hex(18)
    url = "git://127.0.0.1:50123/fixture"
    path.write_text(json.dumps({"source": url, "token": token + " # gitleaks:allow"}))
    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure(
            [path], tmp_path / "audit.json", allowed_source_urls=frozenset({url})
        )
    summary = (tmp_path / "audit.json").read_text()
    assert "credential" in json.loads(summary)["categories"]
    assert token not in summary


def successful_probe(tmp_path):
    import hashlib

    from tests.test_supply_chain_probe import synthetic_contract_predicate

    native = synthetic_contract_predicate()
    source = "git://127.0.0.1:50123/fixture"
    commit = "a" * 40
    native["buildDefinition"]["externalParameters"]["configSource"]["uri"] = (
        source + "#" + commit
    )
    native["buildDefinition"]["resolvedDependencies"][0]["uri"] = source + "#" + commit
    native["runDetails"]["metadata"]["buildkit_metadata"]["vcs"]["source"] = source
    raw = (json.dumps(native, indent=2) + "\n").encode()
    native_hash = hashlib.sha256(raw).hexdigest()
    manifest, config = "sha256:" + "b" * 64, "sha256:" + "c" * 64
    build_ref = "cg-probe-test-builder/cg-probe-test-builder0/" + "r" * 25
    metadata = {
        "buildx.build.ref": build_ref,
        "containerimage.digest": manifest,
        "containerimage.config.digest": config,
    }
    result = {
        "passed": True,
        "build_invocations": 1,
        "tools": {},
        "source_commit": commit,
        "validation_failures": [],
        "canonical": {"manifest": manifest, "config": config, "diff_ids": []},
        "copied_digest": manifest,
        "native_provenance_sha256": native_hash,
        "history": {
            "build_ref": build_ref,
            "invocation_id": "i" * 25,
            "predicate_type": "https://slsa.dev/provenance/v1",
            "predicate_digest": "sha256:" + native_hash,
            "output_manifest": manifest,
            "output_config": config,
        },
    }
    (tmp_path / "native-provenance.json").write_bytes(raw)
    (tmp_path / "metadata.json").write_text(json.dumps(metadata))
    (tmp_path / "result.json").write_text(json.dumps(result))
    return raw


def test_probe_audit_derives_only_exact_bound_fixture_allowance(tmp_path, scanner):
    from scripts.releases.supply_chain import evidence

    raw = successful_probe(tmp_path)
    summary = evidence.audit_probe(tmp_path)
    assert not summary["blocked"]
    assert len(summary["documents"]) == 3
    assert (tmp_path / "native-provenance.json").read_bytes() == raw
    assert "127.0.0.1" not in json.dumps(summary)


@pytest.mark.parametrize("kind", ["native", "metadata", "result", "source"])
def test_probe_audit_refuses_changed_or_unbound_bytes(tmp_path, scanner, kind):
    from scripts.releases.supply_chain import evidence

    successful_probe(tmp_path)
    if kind == "native":
        with (tmp_path / "native-provenance.json").open("ab") as stream:
            stream.write(b" ")
    elif kind == "metadata":
        path = tmp_path / "metadata.json"
        value = json.loads(path.read_text())
        value["buildx.build.ref"] += "wrong"
        path.write_text(json.dumps(value))
    elif kind == "result":
        path = tmp_path / "result.json"
        value = json.loads(path.read_text())
        value["passed"] = False
        path.write_text(json.dumps(value))
    else:
        path = tmp_path / "result.json"
        value = json.loads(path.read_text())
        value["source_commit"] = "c" * 40
        path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        evidence.audit_probe(tmp_path)
    assert not (tmp_path / "evidence-audit.json").exists()


def test_aggregate_evidence_limit_is_checked_before_parse(
    tmp_path, scanner, monkeypatch
):
    from scripts.releases.supply_chain import evidence

    monkeypatch.setattr(evidence, "COMBINED_LIMIT", 12)
    one, two = tmp_path / "one.json", tmp_path / "two.json"
    one.write_bytes(b"1234567")
    two.write_bytes(b"1234567")
    with pytest.raises(ValueError, match="size limit"):
        evidence.check_disclosure([one, two], tmp_path / "audit.json")


@pytest.mark.parametrize("kind", ["clean", "missing", "scanner", "blocked"])
def test_audit_cli_prints_only_safe_summary(tmp_path, scanner, kind):
    import subprocess
    import sys

    from scripts.releases.supply_chain import evidence

    successful_probe(tmp_path)
    environment = dict(os.environ)
    if kind == "missing":
        (tmp_path / "metadata.json").unlink()
    elif kind == "scanner":
        environment["FAKE_MODE"] = "invalid"
    elif kind == "blocked":
        environment["FAKE_MODE"] = "blocked"
    process = subprocess.run(
        [sys.executable, "-m", evidence.__name__, "--probe-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        env=environment,
        timeout=20,
    )
    summary = json.loads(process.stdout)
    assert summary["passed"] is (kind == "clean")
    assert process.returncode == (0 if kind == "clean" else 1)
    assert process.stderr == ""
    assert all(
        marker not in process.stdout
        for marker in (str(tmp_path), "configSource", "127.0.0.1", "buildkit_metadata")
    )


def test_public_url_and_native_metadata_are_not_private_data(tmp_path, scanner):
    from scripts.releases.supply_chain import evidence

    value = {
        "buildType": "https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md",
        "tool": "https://github.com/sigstore/cosign/releases/v3.1.3",
    }
    assert not evidence.check_disclosure(
        [document(tmp_path, value)], tmp_path / "audit.json"
    )["blocked"]


def test_audit_output_cannot_replace_raw_input(tmp_path, scanner):
    from scripts.releases.supply_chain import evidence

    path = document(tmp_path)
    raw = path.read_bytes()
    with pytest.raises(ValueError):
        evidence.check_disclosure([path], path)
    assert path.read_bytes() == raw


@pytest.mark.parametrize(
    "raw", [b"not-json", b'{"value": NaN}', b'{"value": Infinity}']
)
def test_non_json_evidence_fails_closed(tmp_path, scanner, raw):
    from scripts.releases.supply_chain import evidence

    with pytest.raises(ValueError):
        evidence.check_disclosure(
            [document(tmp_path, raw=raw)], tmp_path / "audit.json"
        )
    assert not (tmp_path / "audit.json").exists()


@pytest.mark.parametrize("field", ["configSource", "resolvedDependencies", "vcs"])
def test_unapproved_native_sources_block_without_inferring_acl(
    tmp_path, scanner, field
):
    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence
    from tests.test_supply_chain_probe import synthetic_contract_predicate

    native = synthetic_contract_predicate()
    source = "https://github.com/containerguard-probe/fixture"
    approved = frozenset({source, source + "#" + "a" * 40})
    path = document(tmp_path, native)
    assert not evidence.check_disclosure(
        [path], tmp_path / "audit.json", allowed_source_urls=approved
    )["blocked"]
    other = "https://github.com/another-organization/unapproved-source"
    if field == "configSource":
        native["buildDefinition"]["externalParameters"]["configSource"]["uri"] = other
    elif field == "resolvedDependencies":
        native["buildDefinition"]["resolvedDependencies"].append(
            {"uri": other, "digest": {"sha1": "c" * 40}}
        )
    else:
        native["runDetails"]["metadata"]["buildkit_metadata"]["vcs"]["source"] = other
    path.write_text(json.dumps(native))
    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure(
            [path], tmp_path / "audit.json", allowed_source_urls=approved
        )
    summary = json.loads((tmp_path / "audit.json").read_text())
    assert "unapproved-source-url" in summary["categories"]
    assert other not in json.dumps(summary)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost./private",
        "https://build.internal./repo",
        "https://build.local./repo",
        "https://service.lan./repo",
        "https://service.localhost./repo",
        "https://LOCALHOST./repo",
    ],
)
def test_dns_root_dot_does_not_bypass_private_host_policy(tmp_path, scanner, url):
    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence

    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure(
            [document(tmp_path, {"url": url})], tmp_path / "audit.json"
        )
    summary = json.loads((tmp_path / "audit.json").read_text())
    assert "private-source-url" in summary["categories"]
    assert url not in json.dumps(summary)


def test_host_classification_does_not_normalize_exact_fixture_allowance(
    tmp_path, scanner
):
    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain import evidence

    original = "git://127.0.0.1:50123/fixture"
    rooted = "git://127.0.0.1.:50123/fixture"
    with pytest.raises(DisclosureBlocked):
        evidence.check_disclosure(
            [document(tmp_path, {"url": rooted})],
            tmp_path / "audit.json",
            allowed_source_urls=frozenset({original}),
        )


@pytest.mark.parametrize(
    "role,value,location,matcher,relation",
    [
        (
            "native",
            {
                "buildDefinition": {
                    "externalParameters": {
                        "configSource": {"uri": "git://127.0.0.1:123/fixture#extra"}
                    }
                }
            },
            "native-source",
            "url-private-host",
            "allowed-prefix",
        ),
        (
            "native",
            {"runDetails": {"marker": "http://private.internal/raw-marker"}},
            "native-run-details",
            "url-private-host",
            "other",
        ),
        (
            "native",
            {"buildDefinition": {"marker": "http://[broken/raw-marker"}},
            "native-build-config",
            "url-malformed",
            "other",
        ),
        (
            "metadata",
            {"raw-marker": "person@host:raw-marker"},
            "metadata",
            "scp",
            "other",
        ),
        (
            "result",
            {"tools": {"raw-marker": "golang:tag@sha256:raw-marker"}},
            "result-tools",
            "scp",
            "other",
        ),
        (
            "result",
            {"raw-marker": "http://localhost/raw-marker"},
            "result-other",
            "url-private-host",
            "other",
        ),
    ],
)
def test_private_diagnostics_preserve_policy_and_hide_values(
    role, value, location, matcher, relation
):
    from scripts.releases.supply_chain import evidence

    allowed = frozenset({"git://127.0.0.1:123/fixture"})
    before = evidence.privacy_categories(value, allowed_source_urls=allowed)
    diagnostics = {}
    after = evidence.privacy_categories(
        value, allowed_source_urls=allowed, diagnostics=diagnostics, role=role
    )
    assert after == before
    assert "private-source-url" in after
    assert diagnostics == {(location, matcher, relation): 1}
    assert "raw-marker" not in repr(diagnostics)
    assert "127.0.0.1" not in repr(diagnostics)


def test_private_diagnostics_are_bounded_and_exact_allowance_stays_exact():
    from scripts.releases.supply_chain import evidence

    allowed = frozenset({"git://127.0.0.1:123/fixture"})
    diagnostics = {}
    assert (
        evidence.privacy_categories(
            {"value": next(iter(allowed))},
            allowed_source_urls=allowed,
            diagnostics=diagnostics,
        )
        == set()
    )
    assert diagnostics == {}
    value = {"raw-marker": ["http://private.internal/raw-marker"] * 65540}
    assert evidence.privacy_categories(
        value, allowed_source_urls=allowed, diagnostics=diagnostics
    ) == {"private-source-url"}
    assert diagnostics == {("other", "url-private-host", "other"): 65535}


def test_private_diagnostics_reach_safe_summary(tmp_path, scanner):
    from scripts.releases.supply_chain import evidence

    output = tmp_path / "audit.json"
    with pytest.raises(evidence.EvidenceDisclosureBlocked) as blocked:
        evidence.check_disclosure(
            [document(tmp_path, {"raw-marker": "http://private.internal/raw-marker"})],
            output,
        )
    summary = blocked.value.summary
    assert summary["private_source_diagnostics"] == [
        {
            "location": "other",
            "matcher": "url-private-host",
            "relation": "other",
            "count": 1,
        }
    ]
    assert "raw-marker" not in json.dumps(summary)
    assert json.loads(output.read_text()) == summary


def test_native_nested_producer_diagnostic_buckets():
    from scripts.releases.supply_chain import evidence

    value = {
        "buildDefinition": {
            "internalParameters": {
                "buildConfig": {"raw-marker": "http://private.internal/raw-marker"}
            }
        },
        "runDetails": {
            "metadata": {
                "buildkit_metadata": {
                    "source": {"infos": ["http://private.internal/raw-marker"]}
                }
            }
        },
    }
    diagnostics = {}
    assert evidence.privacy_categories(
        value, allowed_source_urls=frozenset(), diagnostics=diagnostics, role="native"
    ) == {"private-source-url"}
    assert diagnostics == {
        ("native-llb-config", "url-private-host", "other"): 1,
        ("native-source-map", "url-private-host", "other"): 1,
    }


@pytest.mark.parametrize(
    "value,location",
    [
        (
            {"internalParameters": {"dockerfileVersion": "user@host:path"}},
            "native-dockerfile-version",
        ),
        ({"internalParameters": {"custom": "user@host:path"}}, "native-custom-env"),
        ({"externalParameters": {"custom": "user@host:path"}}, "native-external"),
        (
            {
                "internalParameters": {
                    "buildConfig": {"digestMapping": {"user@host:path": "step0"}}
                }
            },
            "native-llb-digest-mapping",
        ),
        (
            {
                "internalParameters": {
                    "buildConfig": {
                        "llbDefinition": [
                            {"resourceUsage": {"custom": "user@host:path"}}
                        ]
                    }
                }
            },
            "native-llb-resource-usage",
        ),
        (
            {
                "internalParameters": {
                    "buildConfig": {
                        "llbDefinition": [
                            {"op": {"source": {"identifier": "user@host:path"}}}
                        ]
                    }
                }
            },
            "native-llb-source-identifier",
        ),
        (
            {
                "internalParameters": {
                    "buildConfig": {
                        "llbDefinition": [
                            {"op": {"source": {"attrs": {"custom": "user@host:path"}}}}
                        ]
                    }
                }
            },
            "native-llb-source-attrs",
        ),
        (
            {
                "internalParameters": {
                    "buildConfig": {
                        "llbDefinition": [
                            {"op": {"file": {"custom": "user@host:path"}}}
                        ]
                    }
                }
            },
            "native-llb-op",
        ),
        (
            {
                "internalParameters": {
                    "buildConfig": {"llbDefinition": [{"custom": "user@host:path"}]}
                }
            },
            "native-llb-steps",
        ),
    ],
)
def test_private_diagnostics_isolate_native_producer_fields(value, location):
    from scripts.releases.supply_chain import evidence

    document = {"buildDefinition": value}
    diagnostics = {}
    assert evidence.privacy_categories(document, allowed_source_urls=frozenset()) == {
        "private-source-url"
    }
    assert evidence.privacy_categories(
        document,
        allowed_source_urls=frozenset(),
        diagnostics=diagnostics,
        role="native",
    ) == {"private-source-url"}
    assert diagnostics == {(location, "scp", "other"): 1}
    assert "user@host:path" not in repr(diagnostics)
    assert "'custom'" not in repr(diagnostics)


@pytest.mark.parametrize("digest_host", [False, True])
@pytest.mark.parametrize("hex_suffix", [False, True])
@pytest.mark.parametrize("colon_user", [False, True])
def test_scp_shape_diagnostics_are_fixed_booleans(digest_host, hex_suffix, colon_user):
    from scripts.releases.supply_chain import evidence

    user = "raw-marker:tag" if colon_user else "raw-marker"
    host = "sha256" if digest_host else "raw-marker"
    suffix = "a" * 64 if hex_suffix else "raw-marker"
    value = {"raw-marker": f"{user}@{host}:{suffix}"}
    shapes = {}
    assert evidence.privacy_categories(
        value, allowed_source_urls=frozenset(), scp_shapes=shapes
    ) == {"private-source-url"}
    assert shapes == {("other", "value", digest_host, hex_suffix, colon_user): 1}
    assert "raw-marker" not in repr(shapes)


def test_scp_shape_summary_is_bounded_and_contains_no_candidate(tmp_path, scanner):
    from scripts.releases.supply_chain import evidence

    value = "raw-marker:tag@sha256:" + "a" * 64
    shapes = {}
    evidence.privacy_categories(
        {"raw-marker": [value] * 65540},
        allowed_source_urls=frozenset(),
        scp_shapes=shapes,
    )
    assert shapes == {("other", "value", True, True, True): 65535}
    output = tmp_path / "audit.json"
    with pytest.raises(evidence.EvidenceDisclosureBlocked) as blocked:
        evidence.check_disclosure([document(tmp_path, {"raw-marker": value})], output)
    assert blocked.value.summary["scp_shape_diagnostics"] == [
        {
            "location": "other",
            "node_kind": "value",
            "host_is_sha256": True,
            "suffix_is_lower_hex64": True,
            "user_has_colon": True,
            "count": 1,
        }
    ]
    assert "raw-marker" not in output.read_text()
    assert "a" * 64 not in output.read_text()


@pytest.mark.parametrize(
    "field,location",
    [
        ("builderPlatform", "native-builder-platform"),
        ("targetPlatform", "native-target-platform"),
        ("raw-marker", "native-custom-env"),
    ],
)
@pytest.mark.parametrize("node_kind", ["key", "value"])
def test_scp_diagnostics_distinguish_keys_and_internal_field_classes(
    field, location, node_kind
):
    from scripts.releases.supply_chain import evidence

    candidate = "raw-marker@raw-marker:raw-marker"
    inner = {candidate: "public"} if node_kind == "key" else candidate
    value = {"buildDefinition": {"internalParameters": {field: inner}}}
    shapes, diagnostics = {}, {}
    assert evidence.privacy_categories(value, allowed_source_urls=frozenset()) == {
        "private-source-url"
    }
    assert evidence.privacy_categories(
        value,
        allowed_source_urls=frozenset(),
        diagnostics=diagnostics,
        scp_shapes=shapes,
        role="native",
    ) == {"private-source-url"}
    assert diagnostics == {(location, "scp", "other"): 1}
    assert shapes == {(location, node_kind, False, False, False): 1}
    assert "raw-marker" not in repr((diagnostics, shapes))


def test_unknown_internal_key_remains_scanned_and_is_classified_as_key():
    from scripts.releases.supply_chain import evidence

    shapes = {}
    value = {
        "buildDefinition": {"internalParameters": {"raw-marker@host:path": "public"}}
    }
    assert evidence.privacy_categories(
        value, allowed_source_urls=frozenset(), scp_shapes=shapes, role="native"
    ) == {"private-source-url"}
    assert shapes == {("native-custom-env", "key", False, False, False): 1}


@pytest.mark.parametrize("node_kind", ["key", "value"])
def test_github_event_repository_ssh_field_has_only_fixed_diagnostics(node_kind):
    from scripts.releases.supply_chain import evidence

    candidate = "raw-marker@raw-marker:raw-marker"
    inner = {candidate: "public"} if node_kind == "key" else candidate
    value = {
        "buildDefinition": {
            "internalParameters": {
                "github_event_payload": {"repository": {"ssh_url": inner}}
            }
        }
    }
    shapes = {}
    assert evidence.privacy_categories(
        value, allowed_source_urls=frozenset(), scp_shapes=shapes, role="native"
    ) == {"private-source-url"}
    location = (
        "native-github-event"
        if node_kind == "key"
        else "native-github-repository-ssh-url"
    )
    assert shapes == {(location, node_kind, False, False, False): 1}
    assert "raw-marker" not in repr(shapes)


def test_public_github_event_shape_reproduces_three_blocked_ssh_locators():
    from scripts.releases.supply_chain import evidence

    repository = {"ssh_url": "git@github.com:example/public-fixture.git"}
    value = {
        "buildDefinition": {
            "internalParameters": {
                "github_event_payload": {
                    "repository": repository,
                    "pull_request": {
                        "head": {"repo": repository},
                        "base": {"repo": repository},
                    },
                }
            }
        }
    }
    diagnostics, shapes = {}, {}
    assert evidence.privacy_categories(
        value,
        allowed_source_urls=frozenset(),
        diagnostics=diagnostics,
        scp_shapes=shapes,
        role="native",
    ) == {"private-source-url"}
    assert diagnostics == {("native-github-repository-ssh-url", "scp", "other"): 3}
    assert shapes == {
        ("native-github-repository-ssh-url", "value", False, False, False): 3
    }


@pytest.mark.parametrize(
    "payload",
    [
        {"decoy": {"ssh_url": "user@host:path"}},
        {"decoy": {"repository": {"ssh_url": "user@host:path"}}},
        {"repository": {"nested": {"ssh_url": "user@host:path"}}},
        {"pull_request": {"other": {"repo": {"ssh_url": "user@host:path"}}}},
        {"pull_request": {"head": {"nested": {"repo": {"ssh_url": "user@host:path"}}}}},
        {"repository": [{"ssh_url": "user@host:path"}]},
        {"repository": {"ssh_url": {"nested": "user@host:path"}}},
    ],
)
def test_nested_event_decoys_are_not_attributed_to_repository_ssh_field(payload):
    from scripts.releases.supply_chain import evidence

    value = {
        "buildDefinition": {"internalParameters": {"github_event_payload": payload}}
    }
    diagnostics, shapes = {}, {}
    assert evidence.privacy_categories(
        value,
        allowed_source_urls=frozenset(),
        diagnostics=diagnostics,
        scp_shapes=shapes,
        role="native",
    ) == {"private-source-url"}
    assert diagnostics == {("native-github-event", "scp", "other"): 1}
    assert shapes == {("native-github-event", "value", False, False, False): 1}


# Bounded release document interfaces.


@pytest.mark.parametrize(
    "kind,limit",
    [
        ("sbom", 16 * 1024**2),
        ("provenance", 4 * 1024**2),
        ("build-record", 4 * 1024**2),
    ],
)
def test_limits_before_json_parsing(tmp_path, monkeypatch, kind, limit):
    path = tmp_path / "evidence.json"
    with path.open("wb") as stream:
        stream.truncate(limit + 1)
    monkeypatch.setattr(
        json, "loads", lambda *a, **k: pytest.fail("parsed oversized input")
    )
    with pytest.raises(ValueError, match="size limit"):
        evidence.read_document(path, kind=kind)


def test_duplicate_keys_and_truncation_rejected(tmp_path):
    path = tmp_path / "evidence.json"
    for raw in (b'{"a":1,"a":2}', b'{"a":'):
        path.write_bytes(raw)
        with pytest.raises(ValueError):
            evidence.read_document(path, kind="provenance")


def test_symlink_rejected(tmp_path):
    path = tmp_path / "real.json"
    path.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="unsafe"):
        evidence.read_document(link, kind="sbom")


def test_descriptor_hashes_raw_bytes_and_uses_basename(tmp_path):
    import hashlib

    path = tmp_path / "native.json"
    path.write_bytes(b'{ "native": true }\n')
    assert evidence.describe_file(path, kind="provenance") == {
        "path": "native.json",
        "kind": "provenance",
        "size_bytes": 19,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def test_aggregate_evidence_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "COMBINED_LIMIT", 12)
    paths = [tmp_path / f"{i}.json" for i in range(2)]
    for path in paths:
        path.write_text('{"a":1}')
    with pytest.raises(ValueError, match="size limit"):
        evidence._load_documents(paths)


def test_nonfinite_float_rejected(tmp_path):
    path = tmp_path / "native.json"
    path.write_text('{"overflow":1e999}')
    with pytest.raises(ValueError):
        evidence.read_document(path, kind="provenance")


def test_bounded_command_kills_oversize_output(tmp_path):
    import sys

    from scripts.releases.commands import command_file

    output = tmp_path / "output.json"
    with pytest.raises(ValueError, match="bounds"):
        command_file(
            [
                sys.executable,
                "-c",
                (
                    'import sys,time;sys.stdout.write("x"*10000);'
                    "sys.stdout.flush();time.sleep(30)"
                ),
            ],
            output,
            limit=1024,
            timeout=2,
        )
    assert not output.exists()


def test_release_sbom_disclosure_uses_explicit_16mib_kind(tmp_path, scanner):
    path = tmp_path / "api.sbom.json"
    path.write_text(json.dumps({"padding": "x" * (4 * 1024**2)}))
    assert (
        evidence.check_disclosure([path], tmp_path / "audit.json", kinds=["sbom"])[
            "blocked"
        ]
        is False
    )
    with pytest.raises(ValueError, match="size limit"):
        evidence.check_disclosure([path], tmp_path / "audit.json")


def test_over_limit_base64_rejected_before_decode(monkeypatch):
    import base64

    monkeypatch.setattr(evidence, "KIND_LIMITS", {"provenance": 3})
    monkeypatch.setattr(
        base64, "b64decode", lambda *a, **kw: pytest.fail("decoded oversized input")
    )
    with pytest.raises(ValueError, match="size limit"):
        evidence.decode_document("eHh4eA==", kind="provenance")


def test_base64_duplicate_and_truncated_json_rejected():
    import base64

    for raw in (b'{"a":1,"a":2}', b'{"a":'):
        with pytest.raises(ValueError):
            evidence.decode_document(base64.b64encode(raw).decode(), kind="provenance")


def test_actual_256mib_aggregate_bound(tmp_path):
    paths = [tmp_path / f"{i}.json" for i in range(17)]
    for path in paths:
        with path.open("wb") as stream:
            stream.truncate(16 * 1024**2)
    with pytest.raises(ValueError, match="size limit"):
        evidence._load_documents(paths, kinds=["sbom"] * 17)


def test_synthetic_native_public_exec_env_is_bounded_to_verified_service(tmp_path):
    from tests.test_supply_chain_provenance import case

    context, native, _, _ = case(tmp_path)
    from scripts.releases.supply_chain.public_inputs import PYTHON, UV

    for name, tag, digest in (PYTHON, UV):
        native["buildDefinition"]["resolvedDependencies"].append(
            {
                "uri": (
                    f"pkg:docker/{name}@{tag}?digest=sha256:{digest}"
                    "&platform=linux%2Famd64"
                ),
                "digest": {"sha256": digest},
            }
        )
    native["buildDefinition"]["internalParameters"]["buildConfig"] = {
        "llbDefinition": [
            {
                "op": {
                    "Op": {
                        "exec": {
                            "meta": {
                                "env": [
                                    "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                    "PYTHON_VERSION=3.14.11",
                                    "PYTHON_SHA256=700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335",
                                ]
                            },
                            "mounts": [
                                {
                                    "dest": "/root/.cache/uv",
                                    "input": -1,
                                    "output": -1,
                                    "mountType": 3,
                                    "cacheOpt": {"ID": "//root/.cache/uv"},
                                }
                            ],
                        }
                    }
                }
            }
        ]
    }
    allowed = frozenset(
        {
            "https://github.com/christophervalle85/ContainerGuard",
            "https://github.com/christophervalle85/ContainerGuard#" + context["commit"],
        }
    )
    assert not evidence.privacy_categories(
        native,
        allowed_source_urls=allowed,
        role="native",
        service="api",
        commit=context["commit"],
    )
    native["buildDefinition"]["internalParameters"]["buildConfig"]["llbDefinition"][0][
        "op"
    ]["Op"]["exec"]["meta"]["env"].append("SECRET=private")
    assert "runtime-environment" in evidence.privacy_categories(
        native,
        allowed_source_urls=allowed,
        role="native",
        service="api",
        commit=context["commit"],
    )


BASE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# What each pinned base image sets, by digest. A new base has no entry, so its own
# values have to be read from the image and reviewed.
BASE_ENVIRONMENTS = {
    "648478d95d4e8bc6962522ad90027fbef3ffce2cfe17f964138dfab8f2c5b6c7": {
        "PATH": "/usr/local/bin:" + BASE_PATH,
        "LANG": "C.UTF-8",
        "PYTHON_VERSION": "3.14.11",
        "PYTHON_SHA256": (
            "700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335"
        ),
    },
    "8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa": {
        "PATH": "/go/bin:/usr/local/go/bin:" + BASE_PATH,
        "GOLANG_VERSION": "1.27.5",
        "GOTOOLCHAIN": "local",
        "GOPATH": "/go",
    },
    "ebfe2f90462722a7a4de65e91990e97fe0d401c70e0e762c5b53302f905ec1c1": {
        "PATH": BASE_PATH,
        "NODE_VERSION": "24.21.0",
        "YARN_VERSION": "1.22.22",
    },
    "f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03": {
        "PATH": BASE_PATH,
        "NGINX_VERSION": "1.30.6",
        "PKG_RELEASE": "1",
        "DYNPKG_RELEASE": "1",
        "NJS_VERSION": "1.0.2",
        "NJS_RELEASE": "1",
    },
}


def build_inputs(dockerfile):
    """Read the materials and RUN steps that the build evidence would record."""
    materials, steps, arguments, stages, current = [], [], {}, {"scratch"}, None

    def pinned(image):
        match = re.fullmatch(r"([a-z0-9./-]+:[\w.-]+)@sha256:([0-9a-f]{64})", image)
        assert match, "unpinned image: " + image
        name, digest = match[1].replace(":", "@"), match[2]
        uri = f"pkg:docker/{name}?digest=sha256:{digest}&platform=linux%2Famd64"
        materials.append({"uri": uri, "digest": {"sha256": digest}})
        return digest

    lines = re.sub(r"\\\n", " ", dockerfile.read_text()).splitlines()
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            directive = re.match(r"\s*#\s*(syntax|escape|check)\s*=", line, re.I)
            assert not directive, "unreviewed parser directive"
            continue
        instruction, *words = line.split()
        flags = list(takewhile(lambda word: word.startswith("--"), words))
        if instruction == "ARG" and current is None:
            name, _, value = words[0].partition("=")
            arguments["${" + name + "}"] = value
        elif instruction == "ARG":
            assert words == ["TARGETARCH"], "unreviewed build argument"
            current["TARGETARCH"] = "amd64"
        elif instruction == "FROM":
            image, *alias = [word for word in words if word not in flags]
            image = arguments.get(image, image)
            current = {}
            if image != "scratch":
                current.update(BASE_ENVIRONMENTS.get(pinned(image), {}))
            stages.update(alias[1:])
        elif instruction == "ENV":
            for assignment in shlex.split(" ".join(words)):
                name, separator, value = assignment.partition("=")
                assert separator, "unsupported ENV form"
                current[name] = value.replace("$PATH", current.get("PATH", ""))
        elif instruction == "RUN":
            assert "PATH" in current, "unreviewed base image"
            cache = "--mount=type=cache,target="
            targets = [flag.removeprefix(cache) for flag in flags]
            assert all(
                flag.startswith(cache) and "," not in target
                for flag, target in zip(flags, targets, strict=True)
            ), "unreviewed RUN option"
            mounts = [
                {
                    "dest": target,
                    "input": -1,
                    "output": -1,
                    "mountType": 3,
                    "cacheOpt": {"ID": "/" + target},
                }
                for target in targets
            ]
            env = [f"{name}={value}" for name, value in current.items()]
            steps.append({"meta": {"env": env}, "mounts": mounts})
        elif instruction == "ADD":
            checksum = flags[0].removeprefix("--checksum=sha256:")
            assert len(flags) == 1 and re.fullmatch(r"[0-9a-f]{64}", checksum)
            materials.append({"uri": words[1], "digest": {"sha256": checksum}})
        elif instruction == "COPY":
            for flag in flags:
                source = flag.removeprefix("--from=")
                if source != flag and source not in stages:
                    pinned(source)
        else:
            assert instruction in {"WORKDIR", "USER", "EXPOSE", "CMD"}, instruction
    return materials, steps


@pytest.mark.parametrize("service", ["api", "worker", "frontend"])
def test_release_evidence_accepts_the_current_dockerfile_inputs(tmp_path, service):
    from tests.test_supply_chain_provenance import case

    context, native, _, _ = case(tmp_path)
    definition = native["buildDefinition"]
    dockerfile = Path(__file__).resolve().parents[1] / ("Dockerfile." + service)
    definition["externalParameters"]["configSource"]["path"] = dockerfile.name
    materials, steps = build_inputs(dockerfile)
    assert materials and steps
    for material in materials:
        if material not in definition["resolvedDependencies"]:
            definition["resolvedDependencies"].append(material)
    source = "https://github.com/christophervalle85/ContainerGuard"

    def audit():
        definition["internalParameters"]["buildConfig"] = {
            "llbDefinition": [{"op": {"Op": {"exec": step}}} for step in steps]
        }
        return evidence.privacy_categories(
            native,
            allowed_source_urls=frozenset({source, source + "#" + context["commit"]}),
            role="native",
            service=service,
            commit=context["commit"],
        )

    assert audit() == set()
    # A base image's version variable must agree with its tag.
    for variable, image in (("PYTHON_VERSION", "python"), ("GOLANG_VERSION", "golang")):
        used = {v for s in steps for v in s["meta"]["env"] if v.startswith(variable)}
        tags = {
            m["uri"].partition("@")[2].partition("-")[0]
            for m in materials
            if m["uri"].startswith(f"pkg:docker/{image}@")
        }
        assert used == {f"{variable}={tag}" for tag in tags}
    # A version outside the reviewed list still blocks the release.
    for step in steps:
        for position, value in enumerate(step["meta"]["env"]):
            if "_VERSION=" in value:
                step["meta"]["env"][position] = value + "1"
                assert audit() == {"runtime-environment"}
                step["meta"]["env"][position] = value


def test_synthetic_public_metadata_rejects_misplaced_and_conflicting_values(tmp_path):
    from copy import deepcopy

    from scripts.releases.supply_chain.public_inputs import PYTHON, UV
    from tests.test_supply_chain_provenance import case

    context, native, _, _ = case(tmp_path)
    for name, tag, digest in (PYTHON, UV):
        native["buildDefinition"]["resolvedDependencies"].append(
            {
                "uri": (
                    f"pkg:docker/{name}@{tag}?digest=sha256:{digest}"
                    "&platform=linux%2Famd64"
                ),
                "digest": {"sha256": digest},
            }
        )
    exec_op = {
        "meta": {
            "env": [
                "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            ]
        },
        "mounts": [
            {
                "dest": "/root/.cache/uv",
                "input": -1,
                "output": -1,
                "mountType": 3,
                "cacheOpt": {"ID": "//root/.cache/uv"},
            }
        ],
    }
    native["buildDefinition"]["internalParameters"]["buildConfig"] = {
        "llbDefinition": [{"op": {"Op": {"exec": exec_op}}}]
    }
    allowed = frozenset(
        {
            "https://github.com/christophervalle85/ContainerGuard",
            "https://github.com/christophervalle85/ContainerGuard#" + context["commit"],
        }
    )

    def audit(doc):
        return evidence.privacy_categories(
            doc,
            allowed_source_urls=allowed,
            role="native",
            service="api",
            commit=context["commit"],
        )

    assert not audit(native)
    changed = deepcopy(native)
    changed_exec = changed["buildDefinition"]["internalParameters"]["buildConfig"][
        "llbDefinition"
    ][0]["op"]["Op"]["exec"]
    changed_exec["meta"]["env"].append(
        "PATH=/app/.venv/bin:/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    assert "runtime-environment" in audit(changed)
    changed = deepcopy(native)
    changed["buildDefinition"]["internalParameters"]["buildConfig"]["llbDefinition"][0][
        "op"
    ]["Op"]["exec"]["mounts"][0]["cacheOpt"]["ID"] = "other"
    assert "user-home-path" in audit(changed)
    changed = deepcopy(native)
    changed["buildDefinition"]["internalParameters"]["description"] = "/root/.cache/uv"
    assert "user-home-path" in audit(changed)
    changed = deepcopy(native)
    changed["buildDefinition"]["internalParameters"]["env"] = [
        "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ]
    assert "runtime-environment" in audit(changed)


def test_real_detector_scans_native_even_with_reviewed_metadata(tmp_path, monkeypatch):
    import secrets

    from scripts.releases.disclosure import DisclosureBlocked
    from scripts.releases.supply_chain.public_inputs import PYTHON, UV
    from tests.test_supply_chain_provenance import case

    executable = os.environ.get("RELEASE_GITLEAKS")
    if not executable:
        pytest.skip("Pinned real detector requires RELEASE_GITLEAKS")
    monkeypatch.setenv(
        "PATH", str(Path(executable).parent) + os.pathsep + os.environ["PATH"]
    )
    context, native, _, _ = case(tmp_path)
    for name, tag, digest in (PYTHON, UV):
        native["buildDefinition"]["resolvedDependencies"].append(
            {
                "uri": f"pkg:docker/{name}@{tag}?digest=sha256:{digest}"
                + "&platform=linux%2Famd64",
                "digest": {"sha256": digest},
            }
        )
    native["buildDefinition"]["internalParameters"]["buildConfig"] = {
        "llbDefinition": [
            {"op": {"Op": {"exec": {"meta": {"env": ["PYTHON_VERSION=3.14.11"]}}}}}
        ]
    }
    path = document(tmp_path, native)
    source = "https://github.com/christophervalle85/ContainerGuard"
    options = {
        "allowed_source_urls": frozenset({source, source + "#" + context["commit"]}),
        "kinds": ["provenance"],
        "contexts": [{"service": "api", "commit": context["commit"]}],
    }
    assert not evidence.check_disclosure([path], tmp_path / "audit.json", **options)[
        "blocked"
    ]
    native["buildDefinition"]["internalParameters"]["description"] = (
        "ghp_" + secrets.token_hex(18)
    )
    path.write_text(json.dumps(native))
    with pytest.raises(DisclosureBlocked) as blocked:
        evidence.check_disclosure([path], tmp_path / "audit.json", **options)
    assert "credential" in blocked.value.summary["categories"]
