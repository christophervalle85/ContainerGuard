# Using the API

How to submit scans, read results, download SBOMs and check policies over HTTP.
Start the project first, as described in the [README](../README.md#run-it-locally).

## Try the scan API

The easiest way to try it is through <http://127.0.0.1:8000/docs>. Expand an
endpoint, click **Try it out**, fill in the request, and click **Execute**.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Check that the API responds |
| POST | `/api/v1/scans` | Queue a real image scan |
| GET | `/api/v1/scans` | Browse scan history, newest submissions first |
| GET | `/api/v1/scans/{scan_id}` | Retrieve one scan, its evidence and severity counts |
| GET | `/api/v1/scans/{scan_id}/packages` | Browse vulnerable packages, most severe first |
| GET | `/api/v1/scans/{scan_id}/findings` | Browse, filter or sort saved findings |
| GET | `/api/v1/scans/{scan_id}/sbom/metadata` | Check SBOM availability and identity |
| GET | `/api/v1/scans/{scan_id}/sbom` | Download the saved SBOM |
| POST | `/api/v1/policies` | Create a named policy and its first version |
| GET | `/api/v1/policies` | Browse policies |
| POST | `/api/v1/policies/{policy_id}/versions` | Save a new version of the rules |
| GET | `/api/v1/policies/{policy_id}/versions` | Browse version history |
| POST | `/api/v1/scans/{scan_id}/evaluations` | Evaluate an explicit policy version |
| GET | `/api/v1/scans/{scan_id}/evaluations` | Browse saved decisions and reasons |

Submit this JSON to `POST /api/v1/scans`:

```json
{"image_reference": "docker.io/library/alpine:3.20"}
```

The API saves a queued attempt, submits its ID to Redis, and returns
`202 Accepted` with `scan_id`, `status: queued`, and `status_url`. Copy the ID
into the retrieval endpoint to follow its progress. A worker may already have
started by the time you make that GET request.

The usual sequence is `queued` → `running` → `completed` or `failed`. A retryable
failure can return it to `queued` before another attempt. If no worker is running,
the scan waits in the queue. The first scan can take longer while Trivy downloads
its vulnerability database.

Open the findings endpoint after completion. New scans return `mock: false`,
including empty pages; older fictional records return `mock: true`. Missing fixes appear as `fixed_version: null`. When an
image holds the same package and version more than once, each copy is listed;
`package_path` tells them apart. It is `null` when the scanner reports no path, as
for system packages, and for scans saved before the field was added. Try
`docker.io/library/alpine:3.20.0` for the image that produced findings in our
local demonstration; counts can change as the scanner database updates.

History and findings accept `limit` (default 20, from 1 to 100) and `offset`
(default 0, up to 2,147,483,647). Both return `items`, `total`, `limit`, and `offset`.
An offset past the last record returns an empty page.

For example, with your generated ID:

```text
GET /api/v1/scans?limit=1&offset=0
GET /api/v1/scans/{scan_id}/findings?severity=HIGH&limit=20&offset=0
```

The optional severity filter accepts `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or
`UNKNOWN`. Filtering happens before pagination, and `total` counts matching
findings. An empty filtered page can mean there are no findings at that severity.
Check the scan status to distinguish a pending or failed attempt from a completed one.

Findings also accept:

- `has_fix`: `true` for findings with a fixed version, `false` for those without.
- `package_type`, `package_name` and `installed_version`: exact matches, up to 1,024
  characters each. Use all three to open one package from the packages endpoint.
- `sort`: `report` (default) keeps the scanner's order. `severity` puts the most
  severe first, then findings with a fix, then orders by vulnerability ID.

`reference_url` is the advisory page the scanner names for a finding. Only an https
link is kept. It is `null` when there was no usable link, and for scans saved before
the field was added.

### Read a scan's evidence

A scan's details include:

- `vulnerabilities`: the total, how many have a fix, and a count for each severity.
  It is `null` until the scan completes.
- `package_count`: how many packages Trivy recognised. `0` means there was nothing to
  check, which is not the same as a clean result. `null` means it was not recorded.
- `operating_system`: `family`, `version` and `support_ended`. `support_ended: true`
  means the release no longer gets security updates, so newer vulnerabilities may be
  missing from the findings. `false` only means Trivy did not report that. The whole
  object is `null` when this was not recorded, as for older scans.
- `failure_code`: why the last attempt failed, or `null`. A scan that is queued again
  for an automatic retry keeps the code of the attempt that failed.

| Failure code | Meaning |
| --- | --- |
| `image_not_found` | The image or tag does not exist, or is not public |
| `registry_rate_limited` | Docker Hub is limiting requests |
| `registry_unavailable` | Docker Hub could not be reached or gave no usable answer |
| `image_unsupported` | The tag has no `linux/amd64` image in a format that can be scanned. This includes tags that hold a single image instead of an index |
| `scanner_timeout` | The scan took too long |
| `scanner_unavailable` | Trivy could not be started |
| `scanner_failed` | Trivy reported an error |
| `output_limit` | The result was larger than the limit |
| `invalid_report` | The result could not be used |
| `persistence_failed` | The result could not be saved |
| `scan_interrupted` | The scan stopped before it finished, for example because its process was killed |
| `enqueue_failed` | The scan could not be added to the queue |
| `resolution_failed` | The image could not be resolved. Used only on scans saved before the first four codes |

### Browse vulnerable packages

The packages endpoint groups findings by package type, name and installed version.
Copies in different places share a group, and `locations` lists their paths. It accepts
`severity`, `has_fix`, `limit` and `offset`:

```text
GET /api/v1/scans/{scan_id}/packages?severity=CRITICAL&has_fix=true
```

Filters apply to findings: a package is listed while at least one of its findings
matches, and its numbers count only those. `total` counts the matching packages.
`fix_versions` lists every fixed version among them. `fixed_version` is set only when
there is exactly one, because the API does not decide which of several is the newest.
Packages with the most critical findings come first, then high, medium, low and unknown.

`facets` holds counts for the filters. Its severity counts and `total` follow
`has_fix` but not `severity`; its `with_fix` follows `severity` but not `has_fix`.

## Download an SBOM

An SBOM is an inventory of software Trivy detected in the submitted image.
After collecting vulnerabilities, the worker makes a separate CycloneDX 1.7
inventory for the same pinned image digest and `linux/amd64` platform. Findings
remain the source for vulnerability counts; the SBOM does not duplicate them.
The scan stays `running` until both stages have settled.

Check `GET /api/v1/scans/{scan_id}/sbom/metadata`. Its status is:

- `pending`: the scan is queued or running.
- `available`: a validated artifact was saved, with its size and SHA-256 checksum.
- `failed`: SBOM generation or validation failed; safe error details explain why.
- `not_generated`: no artifact outcome was saved, including older scans and scans
  that failed before reaching this stage.

To download one, replace SCAN_UUID with a completed scan's ID:

```bash
curl --fail --silent --show-error \
  http://127.0.0.1:8000/api/v1/scans/SCAN_UUID/sbom \
  -o /tmp/containerguard-sbom.json
shasum -a 256 /tmp/containerguard-sbom.json
```

The checksum should match the metadata response. Downloads preserve the original
bytes, use a UUID-based attachment filename, and include a checksum-derived ETag.
The server checks stored size, checksum, and image association before returning
an artifact. A checksum helps detect changed bytes; it is not a signature or proof
that the inventory is complete. Validation checks the supported Trivy output and
image identity, rather than every rule in the CycloneDX schema.

SBOM generation has its own 60-second limit, 10 MiB output limit, and 64 KiB
stderr limit. An expected SBOM failure preserves successful vulnerability
findings and lets the scan complete. It does not rerun the vulnerability scan.
Database write failures can still prevent saving results. The 10 MiB ceiling
applies to each artifact; it does not cap total PostgreSQL storage. There is no
retention job, artifact replacement, or backfill endpoint yet. Submit a fresh
scan to collect a new inventory.

## Evaluate a security policy

A policy gives a scan a set of explicit acceptance rules. It explains a decision;
it does not deploy the image or establish that the image is secure.
In the API docs, submit this body to `POST /api/v1/policies`:

```json
{
  "name": "release-policy",
  "rules": {
    "max_critical": 0,
    "max_high": 5,
    "require_sbom": true,
    "unknown_severity_action": "fail"
  }
}
```

Keep the returned `policy_id` and `policy_version_id`. All four rules are required.
Thresholds must be integers from 0 through 2147483647; numeric strings and booleans
are rejected. `require_sbom` must be a boolean, and UNKNOWN action is exactly
`fail` or `ignore`. Extra fields are rejected to catch misspelled rules. Names
are trimmed, case-sensitive, unique, and limited to 100 characters.

For a completed real Trivy scan, use `POST /api/v1/scans/{scan_id}/evaluations`
with the version UUID you received:

```json
{"policy_version_id": "REPLACE_WITH_POLICY_VERSION_UUID"}
```

The response includes the rule snapshot, severity counts, and a reason for each
rule. Counts equal to a maximum pass. Counts measure saved finding occurrences,
so the same CVE affecting two package occurrences counts twice. MEDIUM and LOW
are reported but have no threshold in this version. UNKNOWN is always counted;
`ignore` lets that rule pass without hiding those findings.

An available, integrity-checked SBOM satisfies `require_sbom`. A missing or
failed SBOM fails that rule when required, while an optional SBOM can allow the
vulnerability rules to pass. Corrupted stored evidence produces an `error`
outcome instead of a policy rejection. Failed, unfinished, and fictional scans
cannot be evaluated as real evidence.

A successful evaluation request returns HTTP 200 with one of these outcomes:

- `passed`: every rule passed.
- `failed`: the image did not meet the rules; the request itself worked.
- `nothing_to_check`: Trivy recognised no packages, so no rule was applied.
- `error`: the saved evidence could not be used. This includes a scan with no findings
  whose package count was not recorded; scan the image again.

Repeating POST for the same scan and version returns the original saved evaluation,
including its ID and timestamp. `evaluator_version` records which edition of these
rules made a decision. After an update that raises it, checking again saves a new
decision and leaves the old one unchanged. Version 2 added `nothing_to_check`; under
version 1 an image without packages could pass. Until such an image is checked again,
its older result can still be `passed` and `current`, so when a scan's `package_count`
is `0`, ignore a `passed` result with `evaluator_version` 1.

GET on the evaluations endpoint retrieves that history without creating a decision.
`current` marks one decision for each policy: the one for the highest policy version
checked, made by the newest evaluator. `latest_policy_version_id` and
`latest_version_number` give the policy's newest version, checked or not. When
`latest_version_number` is higher than `version_number`, the policy has changed since
the version that was checked. These three are worked out on each read, so they can
change while the saved decision stays the same.

The default `sort=newest` lists the latest first. `sort=leading` lists current
decisions first, newest first within each of these groups, then the ones that are no
longer current:

1. `failed` on the policy's newest version
2. `failed` on an older version
3. `error`
4. `nothing_to_check`
5. `passed` on an older version
6. `passed` on the newest version

To change a policy, POST a new `rules` object to
`/api/v1/policies/{policy_id}/versions`. This creates a new version; it does not
edit the old rules or decisions. Evaluation always requires an explicit version
UUID, so creating stricter rules cannot silently change an earlier result.
Saved error outcomes are final too. A fresh scan supplies new evidence.
Policies, versions, and evaluations use the same pagination conventions as scan
history. The [policy notes](architecture/policies.md) and
[SBOM notes](architecture/sboms.md) cover the storage and validation details.

## API validation and errors

For scan submissions, image references must be strings with 1–512 characters after trimming surrounding
whitespace. This is basic input validation; it does not yet validate the full
container reference syntax or check that an image exists.

Invalid request fields, UUIDs, pagination values, filters, and sort orders return
`422` with validation details. An unknown scan UUID returns `404` with
`{"detail": "Scan not found"}`. Both error types use a top-level `detail` field.

Database operation failures return `503` with
`{"detail": "Database temporarily unavailable"}`. Responses exclude raw SQL and
connection details. A failed database write rolls back its transaction. Redis submission failures
return `503` with `{"detail": "Scan queue temporarily unavailable"}`. If PostgreSQL
is reachable, that queued attempt is marked failed with `enqueue_failed`.

A scan accepted with 202 can still fail later in the worker. Read its status and
safe `error_details`; acceptance does not mean the image has been scanned.

SBOM download returns 409 while a scan is unfinished, 404 when no artifact is
available, and a safe 500 if stored artifact integrity checks fail. The metadata
endpoint distinguishes failed generation from an artifact that was never made.
Unknown policies or versions return 404; duplicate policy names and ineligible
scan evaluations return 409. Invalid policy rules return 422. Database outages
return 503 rather than a fabricated policy decision.

## Current scanner limits

The workflow accepts explicit public Docker Hub tags and selects one unambiguous
`linux/amd64` image from an OCI index or Docker manifest list. Private registries,
GHCR resolution, direct single-image manifests, nested indexes, and explicit CPU
variants are not supported. The low-level runner accepts pinned Docker Hub and
GHCR references; the full workflow currently resolves Docker Hub tags only.

Scanner execution defaults to five minutes, 10 MiB of JSON output, and 64 KiB of
diagnostic output. Direct runner callers can change its timeout and output limit.
Registry operations use timeouts and bounded responses. Raw diagnostic text is
not saved as failure details.

Database metadata is an optional snapshot of Trivy's local cache after scanning:
its format version and available update/download timestamps. Missing or unusable
metadata stays null. It is not an immutable database identifier, particularly if
another process changes the shared cache. Zero findings is not proof of security;
unsupported distributions can have incomplete vulnerability coverage.
