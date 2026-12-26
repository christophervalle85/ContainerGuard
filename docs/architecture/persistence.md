# Persistence architecture

Status: implemented. Real scan integration is described in [image scanning](scanning.md).

## Scope

Replace process-local dictionaries with durable scan history while preserving
the existing API response shapes. POST now creates queued Trivy attempts;
workers save real findings. See [image scanning](scanning.md) and
[background jobs](jobs.md).

## Architecture

FastAPI routes use a request-scoped synchronous SQLAlchemy session and a small
set of persistence modules for queries. PostgreSQL stores records. Alembic owns schema
changes. Docker Compose runs PostgreSQL, Redis, and separate API/worker images.
Host development through uv remains available; see [containers](containers.md).

Local development and CI use PostgreSQL 17, SQLAlchemy with Psycopg, and Alembic.
Python dependencies are locked in uv.lock. Integration tests use PostgreSQL.

## Tables and relationships

### Image

UUID primary key, registry, repository, resolved digest, and platform. These
identity fields are non-null. A unique constraint covers their combined identity.
Multiple scan attempts may reference the same image. Mock submission does not
create an Image row or fabricate a digest.

### Scan

UUID primary key, submitted image reference, nullable Image foreign key, status,
UTC creation/start/completion timestamps, nullable scanner name/version and
available database metadata, and nullable safe error details. A completed scan also
records how many packages the scanner recognised, the operating system family and
version, and whether that release stopped getting security updates. Null in the
package count or the support flag means "not recorded". Keep failed or
unresolved attempts even when no image identity exists. Enforce the four status
values in storage: queued, running, completed, failed.

Mock scans complete immediately, without claiming a real scanner ran. Store
creation/completion times; image association and real scanner metadata stay null.
History orders by creation time descending with a stable UUID tie-breaker. Index
history ordering and the image foreign key.

### Finding

UUID primary key and non-null Scan foreign key, vulnerability ID, package name,
package type, target, nullable package path, installed version, nullable fixed
version, severity, title, and nullable reference URL. Index the scan association and
scan/severity lookup.
Preserve UNKNOWN severity and null fixed versions.

A finding identifies an occurrence, not just a CVE. Its position in the scanner
report identifies it within one scan, and the pair is unique. Package details are
not a key: an image can hold the same package and version more than once, and
system packages have no file path to tell the copies apart. Every reported
occurrence is saved and counted. The package path is null when the scanner gives
none and for scans saved before the column existed. Mock package type/target
values are explicitly fictional. The same vulnerability may appear for multiple
packages, paths, or targets. Deleting a scan may cascade its findings; deleting a referenced
image is restricted so historical scan associations are not silently lost.

### Artifacts and policies

`sbom_artifacts` stores one final available/failed inventory outcome per scan,
including original binary bytes and identity/checksum metadata. Policy identities
have immutable rule versions. Evaluations reference an explicit scan, policy version
and evaluator version, and preserve counts, explanations, and a rule snapshot. Unique constraints
protect duplicate artifact associations, version numbers, and evaluations.
See [SBOM artifacts](sboms.md) and [security policies](policies.md) for constraints,
concurrent write behavior, eligibility, and retrieval contracts.

## Writes, reads, and errors

Generate the scan UUID and commit a queued Trivy record before submitting its
ID to Redis. The worker claims the row in a short transaction and performs
external work after committing. Completion associates the image, inserts
findings and the SBOM outcome, and marks the scan completed atomically. A failed completion rolls
back before a separate failure transaction. No partially populated scan is
reported as completed. Redis submission and PostgreSQL writes are separate;
manual recovery handles interrupted queued or running attempts with no saved
image, findings, or artifact outcome. It never reopens a terminal scan.

Get/list operations query PostgreSQL. Apply severity filtering, ordering,
counts, limit, and offset in SQL rather than loading all records into Python.
Keep findings order stable with an explicit internal occurrence-order field;
this preserves the existing mock ordering. Group findings by package type, name and
installed version in SQL too, so counts and paging cover the whole scan. Text is sorted
by its bytes, which keeps pages the same whatever locale the database uses. Unknown scan IDs still return the
documented 404. Invalid inputs still return 422. Database failures return a safe
503 response without connection strings or raw SQL errors; document this in
OpenAPI and test that failed writes are not accepted.

Use explicit conversion from database records to existing response models.
Expose mock: true for mock scans and mock: false for Trivy attempts, including
empty finding pages.
Routes use the repository directly; no process-local scan store remains.

## Migrations

| Revision | Change |
| --- | --- |
| `0001` | Images, scans and findings |
| `0002` | SBOM artifacts |
| `0003` | Policies, versions and evaluations |
| `0004` | Findings identified by report position; package path |
| `0005` | Package count, operating system, reference URL; one evaluation per evaluator version |

Migration `0005` fills the package count of completed scans from their saved SBOM, one
at a time. It checks the size and checksum before reading an inventory and counts its
`library` components. A scan whose SBOM is missing or fails any check keeps a null
count. The operating system and links were not saved before, so they stay null too.
Generated SQL (`alembic upgrade --sql`) cannot read saved rows and leaves every count
null.

The migration does not change saved evaluations. Its downgrade fails without changing
anything when an evaluation has the outcome `nothing_to_check`, or when a scan has two
results for the same policy version. Otherwise it drops the new columns.

## Configuration and local development

Read DATABASE_URL from configuration. Document local demonstration credentials
in .env.example; real .env files remain ignored. Never log the database URL.
Bind the development database port to localhost, use a named data volume, and
add a PostgreSQL health check. Document the port and how to change it if occupied.

Run Alembic upgrades as an explicit step before starting the API. Do not call
metadata.create_all at application startup or let every request run migrations.
Explain that container restart preserves the volume, while removing volumes
intentionally deletes data. Database setup instructions must not require a
privileged Docker socket inside the application.

## Test isolation and CI

Use a dedicated PostgreSQL test service/container and a separately configured
TEST_DATABASE_URL. The test harness must reject a test target that matches the
development target and require the dedicated test database name before cleanup.
Only clean the verified test database. Never truncate or drop development tables.

Run Alembic from an empty test database to verify migrations. Isolate API tests
through a test-session dependency override and database cleanup between tests.
Keep transaction rollback tests independent of test harness rollback behavior.
Prove committed records are visible through a new session. Add relationship,
occurrence uniqueness, repeated CVE, UNKNOWN, null fixed-version, and unresolved
failed-scan cases. Exercise safe database-unavailable behavior.

CI starts PostgreSQL services and isolated test Redis, waits for readiness, runs
migrations, then runs
the API/database suite plus existing lint/format checks. No live registry access
is needed. The health-only endpoint remains a process liveness check.

## Verification

- Migrations create the schema from an empty PostgreSQL database.
- Existing API behavior works through PostgreSQL with isolated tests in CI.
- Scan and findings insertion is atomic; storage constraints are verified.
- A failed unresolved attempt can be stored without an Image row.
- Submit through the API, restart the API, and retrieve the same ID and findings.
- Restart the PostgreSQL container without deleting its volume and retrieve again.
- README covers configuration, migrations, test setup, restart/reset semantics,
  and background job configuration.

## Deferred work

Accounts, the dashboard, retention management, and cloud deployment remain
future work. Digest resolution and real
scanner execution are covered in [image scanning](scanning.md).
