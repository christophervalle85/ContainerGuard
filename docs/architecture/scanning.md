# Image scanning

ContainerGuard scans image contents with Trivy without running the image.
The API queues real scans for an RQ worker. The synchronous development helper
remains available for debugging and bypasses background retries.
See [background jobs](jobs.md) for submission and recovery behavior.

## Image identity

A tag can change, and a tag can point to images for several platforms. We resolve
an explicit Docker Hub tag to the digest of its `linux/amd64` image manifest
before invoking Trivy. The registry helper requests anonymous pull access from
Docker Hub's token service, uses fixed HTTPS endpoints, rejects redirects, and
bounds response sizes. Network operations have configurable timeouts.

The selector accepts OCI indexes and Docker manifest lists. It requires one
matching platform entry and validates the selected manifest type and SHA-256
digest. Missing or ambiguous matches are errors. Nested indexes and explicit
CPU variants are currently unsupported. Single-image manifests and GHCR
resolution still need their own handling; the command builder already accepts
pinned references from Docker Hub and GHCR.

Keep the submitted tag separate from the resolved identity. The original
reference explains what the operator requested; the digest and platform identify
what was scanned.

## Scanner execution and output

The command builder passes individual arguments to Trivy, scans a remote image,
and requests vulnerability findings as JSON. Execution uses no shell, with a
wall-clock deadline and separate limits for JSON output and diagnostic output.
Raw diagnostic text is not included in public error messages.

The parser preserves package type, target, package path when reported, installed
version, and vulnerability ID for each finding occurrence. Missing fixed versions
stay null. The advisory link in `PrimaryURL` is kept only when it is a plain https
address of at most 2,048 characters, with a host and no credentials; otherwise it is
null and the finding is still saved. Missing or unrecognized severity becomes UNKNOWN. A valid report with no
vulnerabilities produces an empty list. Zero findings does not establish that an image is safe;
in particular, an unsupported distribution may no longer receive useful
vulnerability updates.

The package count is the number of `Packages` entries across all results. A missing
`Packages` or `Results` key counts as zero, and an entry of the wrong type makes the
report invalid. The operating system family and version come from `Metadata.OS`; text
that is not printable or is longer than 64 characters is dropped without failing the
scan. Trivy writes `EOSL` only when a release no longer gets security updates, so a
missing flag is saved as false. That means no warning was reported, not that support is
confirmed. A flag that is not a boolean is saved as not recorded.

The workflow compares the reported digest with the pinned input. Scanner version
comes from the report. After scanning, a bounded `trivy --version --format json`
command reads the available local-cache vulnerability database metadata. The
parser checks executable version against the report and validates the database
format version and available timezone-aware timestamps. Missing or unusable
metadata stays null without failing an otherwise successful scan. This is a
post-scan cache snapshot, not an immutable database identity; another process can
change the shared cache. Image OS metadata is not a substitute.

## Registry failures

| Cause | Saved code | Retried |
| --- | --- | --- |
| Image or tag not found, or access denied | `image_not_found` | No |
| Request limit reached | `registry_rate_limited` | Yes |
| Registry unreachable or temporarily failing | `registry_unavailable` | Yes |
| Response too large, unreadable or malformed | `registry_unavailable` | No |
| A readable response without a usable `linux/amd64` image, such as a single-image tag | `image_unsupported` | No |

Older scans can hold `resolution_failed`, which covered all of these. The API returns
the code as `failure_code`, and returns null for text it does not recognise.

## Persistence boundary

API submission first commits a queued attempt. A worker locks and claims that
row, committing its running state and start time before external work begins.
The direct development helper creates a running attempt immediately. Registry resolution and scanner execution happen outside that
transaction. A completion transaction associates the image, inserts findings,
and marks the scan completed together. The image identity uniqueness constraint
allows repeated scans to share one image row while keeping findings separate.

Failed completion writes roll back before failure is recorded in a separate
transaction. Failed attempts retain a known error code, fixed safe message, and
completion time. Completion and failure lock the scan row and require a running
Trivy attempt; they cannot overwrite an already terminal record.

If the database cannot save an attempt or its failure record, the workflow raises
the database error rather than claiming a durable outcome. Interrupted running
scans require the guarded manual recovery procedure in [background jobs](jobs.md);
there is no automatic recovery. Retryable failures return to queued when RQ has
budget remaining, using the same scan ID. Permanent and exhausted failures
receive a terminal failure record.

API retrieval marks real attempts `mock: false` regardless of finding count,
filtering, or lifecycle state. Earlier mock records remain distinguishable.

## Verification

Routine tests use sample registry responses, scanner reports, temporary local
executables, and isolated PostgreSQL and Redis test services. They do not download
images or depend on public registry availability.

A live local smoke test resolved `docker.io/library/alpine:3.20` to
`sha256:c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e`
and scanned that pinned image with Trivy 0.75.0 on October 6, 2026. The report
matched the digest and `linux/amd64` platform and contained zero findings. The
earlier tag scan warned that Alpine 3.20 was no longer supported. This smoke
test verified resolution, execution, and parsing; it did not save a scan to the
database.


Persistence was also verified through new database sessions and API retrieval.
On October 7, 2026, `docker.io/library/alpine:3.20.0` resolved to
`sha256:216266c86fc4dcef5619930bd394245824c2af52fd21ba7c6fa0e618657d4c3b`
and produced 70 persisted findings, including a repeated CVE on distinct packages.
A randomly generated absent tag produced a durable failed attempt with no image
link and `resolution_failed: Image reference could not be resolved`. The same failure
is now saved as `image_not_found`.

A subsequent scan saved database format version 2 with `UpdatedAt`
`2026-10-06T13:07:05.606377799Z`, `NextUpdate`
`2026-10-07T13:07:05.606377538Z`, and `DownloadedAt`
`2026-10-06T18:47:47.88503Z`. These observed values are not a freshness guarantee.
The [development guide](../development/guide.md#direct-scans-for-debugging) includes a reproducible command. Tests also exercise
truncated chunked HTTP responses so interrupted registry transfers become saved
resolution failures instead of leaving a running attempt.

Container verification repeated the real scan from a fresh database and Trivy
cache on October 8, 2026. Alpine 3.20.0 resolved to `sha256:216266c86fc4dcef5619930bd394245824c2af52fd21ba7c6fa0e618657d4c3b` on
`linux/amd64`. Trivy 0.75.0 produced 70 persisted
findings with mock: false. The stored database metadata was:

```json
{
  "Version": 2,
  "UpdatedAt": "2026-10-08T19:05:21.721409049Z",
  "NextUpdate": "2026-10-09T19:05:21.721408648Z",
  "DownloadedAt": "2026-10-08T21:50:40.138037468Z"
}
```

These are observations of this run, not fixed counts or a database freshness
promise. The worker remained healthy while busy, and its cache remained writable
and reusable after application container replacement.
