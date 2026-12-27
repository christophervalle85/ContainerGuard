# Developing ContainerGuard

Working on the code: running parts of it on the host, the checks, and where things
live. Run the commands from the repository root.

## Develop the dashboard on the host

Use Node 24 and keep the API/worker containers running. From the repository root:

```bash
npm --prefix frontend ci
npm --prefix frontend run dev
```

Open <http://127.0.0.1:5173>. Vite forwards relative API requests to port 8000.
Compose serves its separately built dashboard on port 8080; host edits need a
frontend rebuild to appear there. The [dashboard guide](../../frontend/README.md)
covers configuration, screen behavior, browser tests, and troubleshooting.

The scan page checks an unfinished scan by itself, every three seconds at first
and less often later, until it completes or fails. It keeps trying after an
error and pauses while the tab is hidden. Reloading reads the existing scan; it
neither submits a job nor cancels one. If a POST response is lost, check saved
history before submitting again: the original request may have succeeded.

## Develop with Python on the host

For editing with automatic API reload, install
[uv](https://docs.astral.sh/uv/getting-started/installation/) and
[Trivy](https://trivy.dev/) on the machine running the worker. The project uses
Python 3.14; uv can install it. On macOS, `brew install trivy` installs the scanner.
Stop the containerized API and worker first so they do not compete with host
processes for ports or jobs:

```bash
docker compose --env-file .env stop api worker
uv python install
uv sync --locked
docker compose --env-file .env up -d --wait db redis
uv run --env-file .env alembic upgrade head
uv run --env-file .env uvicorn app.main:app --reload --host 127.0.0.1
```

In a second terminal, from the project folder:

```bash
uv run --env-file .env python -m app.jobs.worker
```

These commands use the same `.env` configuration as the container setup. Keep the worker running to process jobs and scheduled retries. Restart it
after changing worker code. Ctrl+C requests a graceful stop; an active job may
finish before the worker exits. Apply `alembic upgrade head` after schema changes.

## Direct scans for debugging

Normal submissions go through the API and worker. This development
command runs a scan directly, bypassing Redis and background retries. It is
useful for inspecting the stored image identity and scanner metadata. Start
PostgreSQL and apply migrations first, then run it from the project folder:

```bash
uv run --env-file .env python - docker.io/library/alpine:3.20.0 <<'PY'
import json
import sys

from sqlalchemy.orm import Session

from app.api.schemas import ScanSubmission
from app.persistence.database import get_engine
from app.persistence.models import Image, Scan
from app.persistence.repository import get_scan_findings
from app.scanning.workflow import perform_trivy_scan

engine = get_engine()
with Session(engine) as session:
    scan_id = perform_trivy_scan(
        session, ScanSubmission(image_reference=sys.argv[1])
    )

with Session(engine) as session:
    scan = session.get(Scan, scan_id)
    image = session.get(Image, scan.image_id) if scan.image_id else None
    page = get_scan_findings(session, scan_id, limit=5, offset=0)
    print("Scan ID:", scan_id)
    print("Status:", scan.status)
    print("Digest:", image.digest if image else None)
    print("Platform:", image.platform if image else None)
    print("Trivy version:", scan.scanner_version)
    print("Database metadata:", json.dumps(scan.scanner_database_metadata))
    print("Findings:", page.total)
    print("Error:", scan.error_details)
    for finding in page.items:
        print(finding.vulnerability_id, finding.package_name, finding.severity.value)
    raise SystemExit(1 if scan.status == "failed" else 0)
PY
```

The first scan can take longer while Trivy downloads its vulnerability database.
Submitted images are inspected remotely, without running them or accessing
Docker's socket. This direct helper requires Trivy installed on the host.

Copy the printed scan ID into the GET endpoints in the API docs. Real findings
return `mock: false`, even for empty pages. The scan endpoint shows the submitted
reference and status; the command also prints stored identity, metadata, and errors.

For a missing-image demonstration, rerun the command with an intentionally absent
tag such as `docker.io/library/alpine:containerguard-missing-example`. Expect a
saved `failed` attempt, a safe `image_not_found` message, no image association,
and exit code 1. This differs from a completed scan with zero findings.

## Run the checks

From the project folder:

```bash
docker compose --env-file .env --profile test up -d --wait test-db test-redis
uv run --locked --env-file .env pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

Tests cover the API, registry responses, bounded subprocesses, Trivy parsing,
optional database metadata, SBOM validation and storage, policy rules, immutable
versions and evaluations, concurrent writes, migrations, and safe failures.
Routine checks use fixtures and local stand-in executables; they do not need
Trivy installed or public registry access. TEST_REDIS_URL must point to a
dedicated Redis test service. TEST_DATABASE_URL must point to containerguard_test;
the harness rejects a target matching development before cleanup. Test configuration rejects URL query options that could override the
validated target and confirms the connected database name before schema changes.
Tests create disposable schemas inside that database, apply migrations,
and override API sessions to use the isolated storage. They do not clear your
development history. Some tests use real commits and new sessions to verify data.
Redis tests use disposable queue names and remove only their own jobs; they
never flush the Redis database. Test configuration rejects using the development
Redis server, even with a different logical database number. No separate test
migration command is needed locally.

To apply formatting changes, run `uv run ruff format .`, then repeat the checks.

GitHub Actions starts separate PostgreSQL services and test Redis, applies
migrations, and runs the checks on pushes to `main` and on pull requests.
In an earlier CI exercise, I deliberately changed the health response on a test
branch, watched the pull request's test fail, and restored the response to get a
passing run.

### Frontend checks

With Node 24 selected, run these from the repository root:

```bash
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run format:check
npm --prefix frontend run typecheck
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend exec -- playwright install chromium
npm --prefix frontend run test:e2e
```

Browser tests own port 4173 and intercept API calls with fixed responses. They do
not submit real scans. GitHub Actions runs a separate frontend job alongside the
backend checks. Component and browser tests complement live Compose verification;
they do not establish production capacity or a complete accessibility audit.

### Security checks

CI also scans reachable Git history with Gitleaks, both lockfiles (including
development dependencies), and the three built `linux/amd64` runtime images.
HIGH and CRITICAL findings block the gate, including unfixed findings. Scanner
errors, missing targets, and malformed reports fail the job. Valid vulnerability
reports are retained for seven days; secret reports are not uploaded.

On a Linux amd64 machine with Docker and Python 3:

```bash
bash scripts/install_security_tools.sh /tmp/containerguard-security-bin
export PATH="/tmp/containerguard-security-bin:$PATH"
gitleaks git . --config security/gitleaks.toml --redact=100 --no-banner
python3 -m scripts.scan_security --kind filesystem --input . --target . \
  --expected-target uv.lock --expected-target frontend/package-lock.json \
  --output-dir /tmp/containerguard-security-dependencies
docker build --platform linux/amd64 -f Dockerfile.api -t containerguard-api:security .
python3 -m scripts.scan_security --kind image --input containerguard-api:security \
  --target containerguard-api:security --output-dir /tmp/containerguard-security-api
```

Repeat the image commands for `worker`; for `frontend`, use `Dockerfile.frontend`
with build context `frontend`. CI contains the complete matrix. The installer
builds Trivy from checksum-pinned source with reviewed Go patches; its first
build needs internet access and can take several minutes. The API and worker use
lean Alpine Python runtimes, with build tools and pip excluded from the runtime.

`security/exceptions.json` is empty. Any future exception must identify the exact
finding, package, and image/lockfile scan target, give an owner and review reason,
and expire within 30 days. Invalid or expired exceptions fail the gate. These
release checks are separate from the policies users apply to submitted images.
Builder stages and PostgreSQL/Redis service images are outside the runtime-image
gate. Localhost binding and containers do not supply authentication or guarantee
that an image is safe. See [security boundaries](../architecture/security.md)
and the [verification record](verification.md) for scope and
remaining checks.

## Where things live

- `app/main.py`: the FastAPI application, scan routes, and router registration.
- `app/api/`: scan, SBOM, policy, and evaluation HTTP contracts and routes.
- `app/api/schemas.py`: request and response models, scan states, and severities.
- `app/persistence/database.py`: database engine and request session lifecycle.
- `app/persistence/models.py`: image, scan, finding, artifact, policy, version, and evaluation models.
- `app/persistence/repository.py`: scan writes, reads, filtering, and pagination.
- `app/persistence/findings.py`: severity counts and findings grouped by package.
- `app/persistence/artifacts.py`, `policies.py`, and `evaluations.py`: focused persistence services.
- `app/policies/`: validated policy types and a pure rule evaluator.
- `app/registries/`: Docker Hub requests and image digest resolution.
- `app/scanning/trivy/`: bounded vulnerability/SBOM execution and output validation.
- `app/scanning/workflow.py`: coordinates real scans and saves their outcomes.
- `app/jobs/`: Redis connections, submission, worker entry point, and manual recovery.
- `migrations/` and `alembic.ini`: database schema migrations.
- `Dockerfile.api` and `Dockerfile.worker`: separate non-root runtime images.
- `compose.yaml`: frontend, API, worker, migration, database, Redis, and isolated test services.
- `frontend/`: React/TypeScript dashboard, locked npm packages, and browser tests.
- `Dockerfile.frontend`: Node build stage and unprivileged Nginx runtime.
- `docs/architecture/frontend.md`: browser contracts, polling, and error handling.
- `app/logging_config.py`: correlated JSON application logs.
- `docs/architecture/containers.md`: container runtime and operational decisions.
- `docs/architecture/persistence.md`: storage design and decisions.
- `docs/architecture/scanning.md`: scanning decisions, current limits, and live test notes.
- `docs/architecture/jobs.md`: queue lifecycle, retries, and recovery decisions.
- `docs/architecture/sboms.md` and `policies.md`: artifact and policy behavior.
- `app/scanning/mock_scanner.py`: fictional findings retained for legacy records and tests.
- `tests/`: unit tests and isolated PostgreSQL/Redis integration tests.
- `pyproject.toml`: dependencies and settings for pytest and Ruff.
- `uv.lock`: exact dependency versions used to recreate the environment.
- `.python-version`: the project's Python version.
- `.github/workflows/ci.yml`: the automated GitHub checks.
- `scripts/releases/`: checked archive handoffs, isolated runtime verification, publication and release assets.
- `.github/workflows/release.yml`: trusted-tag checks, separate publisher and draft notes.
- `docs/architecture/releases.md` and `docs/releases.md`: release design and installation.
- `scripts/` and `security/`: fail-closed vulnerability gate, pinned tools, and exceptions.
- `app/persistence/admission.py`: atomic outstanding-scan capacity.
- `docs/development/verification.md`: local, committed-checkout, and GitHub CI verification evidence.
- `docs/demo.md` and `docs/images/`: walkthrough and screenshots of real results.
- `.env.example`: local demonstration database and queue configuration.

Commit the lockfile. Keep `.venv`, caches, and real credentials out of Git.
uv recreates the local environment from the committed dependency files.
