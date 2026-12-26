"""Exercise the installer's rejection paths without network or Docker access."""

import io
import json
import platform
import re
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run_installer():
    # Run the exact Python payload shipped by the Bash entry point.
    source = (ROOT / "scripts/install_security_tools.sh").read_text()
    payload = source.split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
    exec(compile(payload, "install_security_tools.sh", "exec"), {})


def test_installer_rejects_unsupported_platform_before_download(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(sys, "argv", ["installer", str(tmp_path / "bin")])
    with pytest.raises(SystemExit, match="supports Linux amd64 only"):
        run_installer()
    assert not (tmp_path / "bin").exists()


def test_installer_rejects_checksum_mismatch_without_installing(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(sys, "argv", ["installer", str(tmp_path / "bin")])
    monkeypatch.chdir(tmp_path)
    (tmp_path / "security").mkdir()
    (tmp_path / "security/tools.json").write_text(
        json.dumps(
            {"gitleaks": {"url": "https://example.invalid/tool", "sha256": "0" * 64}}
        )
    )
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(b"modified archive")
    )
    with pytest.raises(SystemExit, match="checksum mismatch"):
        run_installer()
    assert not (tmp_path / "bin/gitleaks").exists()


def test_repeated_scanner_and_python_versions_agree():
    from app.scanning.trivy.sbom import NEW_SCAN_VERSIONS
    from scripts.releases.supply_chain.sbom import SCANNER_VERSION

    trivy = json.loads((ROOT / "security/tools.json").read_text())["trivy"]
    worker = (ROOT / "Dockerfile.worker").read_text()
    api = (ROOT / "Dockerfile.api").read_text()
    assert trivy["version"] in NEW_SCAN_VERSIONS
    assert trivy["version"] == SCANNER_VERSION
    # The standalone scripts keep their own lists; a release fails if one is missed.
    for script in ("scripts/scan_security.py", "scripts/releases/checks.py"):
        listed = set(
            re.findall(r'"(0\.75\.0(?:\+cg\.\d+)?)"', (ROOT / script).read_text())
        )
        assert listed == NEW_SCAN_VERSIONS, script
    assert f'app.ver={trivy["version"]}"' in worker
    assert f"golang:{trivy['go_version']}-alpine@sha256:" in worker
    modules = {
        "golang.org/x/net": trivy["x_net_version"],
        "github.com/containerd/containerd/v2": trivy["containerd_version"],
        "github.com/go-jose/go-jose/v4": trivy["go_jose_version"],
        "github.com/klauspost/compress": trivy["klauspost_compress_version"],
        "go.opentelemetry.io/otel": trivy["opentelemetry_version"],
        "go.opentelemetry.io/otel/sdk": trivy["opentelemetry_version"],
        "go.opentelemetry.io/otel/trace": trivy["opentelemetry_version"],
    }
    go_get = next(line for line in worker.splitlines() if "go get " in line)
    requested = go_get.split("go get ", 1)[1].split()
    assert sorted(requested) == sorted(f"{k}@v{v}" for k, v in modules.items())
    python_images = {
        line
        for text in (api, worker)
        for line in text.splitlines()
        if line.startswith("ARG PYTHON_IMAGE=")
    }
    assert len(python_images) == 1
    # The image's own variable must name the Nginx version that is installed.
    frontend = (ROOT / "Dockerfile.frontend").read_text()
    nginx = re.search(r"^ENV NGINX_VERSION=(\S+)$", frontend, re.MULTILINE)[1]
    installed = re.findall(r"\bnginx(?:-module-\w+(?:-\w+)?)?=(\S+)", frontend)
    assert len(installed) == 5
    assert all(re.match(re.escape(nginx) + r"[-.]", v) for v in installed)
