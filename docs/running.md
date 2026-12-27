# Running ContainerGuard

Setup beyond the quick start in the [README](../README.md#run-it-locally), day-to-day
operation, recovery and troubleshooting. Run the commands from the repository root.

## What starts

If you already have a `.env`, keep it and add any missing settings from
`.env.example`. The example credentials are for local demonstrations. Real
`.env` files are ignored by Git and excluded from the image build context.

Compose builds separate frontend, API, and worker images, starts PostgreSQL and Redis,
and runs `alembic upgrade head` before starting the application services. Check
startup with:

```bash
docker compose --env-file .env ps -a
```

Expect `frontend`, `api`, `db`, `redis`, and `worker` to become healthy. The `migrate` service
should show `Exited (0)`; it has finished its job. A worker health check confirms
its own registration and recent heartbeat, not that every scan will succeed.

Open the dashboard at <http://127.0.0.1:8080>. Use Scans for submission and
evidence, and Policies for immutable rule versions. The detail view follows an
unfinished scan automatically; completion describes processing, while a saved
policy evaluation explains whether the evidence meets your selected rules.

Open <http://127.0.0.1:8000/health> for `{"status":"ok"}` and
<http://127.0.0.1:8000/docs> for the interactive API. The first scan can take
longer while Trivy downloads its vulnerability database into the worker's named
cache volume. Internet access is needed for image resolution and scanner updates.

The API image contains Python and the locked application dependencies. The worker
also contains the patched Trivy build `0.75.0+cg.4`. Both run as UID/GID 10001, and neither mounts Docker's
socket. Submitted images are inspected remotely, without running them.
Application code is copied during the build, so rebuild after changing it.

## Configuration and ports

Container clients use `CONTAINER_DATABASE_URL` with `db:5432` and
`CONTAINER_REDIS_URL` with `redis:6379`. Host-based development commands use
`DATABASE_URL` at `127.0.0.1:5433` and `REDIS_URL` at `127.0.0.1:6380`.
Inside an application container, localhost means that container itself.

Keep database credentials in both database URLs consistent with `POSTGRES_*`.
Percent-encode special characters in URL credentials, such as `@` as `%40`.
Changing `POSTGRES_PASSWORD` does not change a password in an already initialized
PostgreSQL volume; existing databases need an explicit password change.

Published frontend, API, database, and Redis ports bind to localhost. If a port is occupied,
change `FRONTEND_PORT`, `API_PORT`, `POSTGRES_PORT`, or `REDIS_PORT`. Update host URLs alongside
changed database/Redis ports; container URLs keep their internal ports. Test
services use separate ports 5434 and 6381 and dedicated storage.

## Submission limits

Submit an explicit Docker Hub tag such as `docker.io/library/alpine:3.20.0`.
`docker.io/alpine:3.20.0` is also supported. Other registries, credentials, URLs,
digest inputs, and missing tags receive 422 before a scan is saved.

`MAX_ACTIVE_SCANS` defaults to 20 (allowed range 1–1000). It counts queued and
running real scans, including delayed retries. At the
limit, submission returns 429 with `Retry-After: 30`, without creating a row or
job. That header is a retry hint. The dashboard explains the rejection and does
not repeat the submission automatically.

Admission is serialized in PostgreSQL across application processes. The normal
Compose setup executes one job at a time in one worker. An interrupted scan that is
saved as failed gives up its slot. One that still says running keeps it until you
inspect and recover it; see [recovery](#recover-an-interrupted-scan) and the
[job lifecycle](architecture/jobs.md). Database lock contention and
queue outages return safe 503 responses.

## Update an existing installation

After pulling changes, build the new images, stop the application services,
and explicitly rerun migrations. This sequence does not depend on the exit state
of an older migration container:

```bash
docker compose --env-file .env build frontend api worker
docker compose --env-file .env stop frontend api worker
docker compose --env-file .env up -d --wait db redis
docker compose --env-file .env run --rm --no-deps migrate
docker compose --env-file .env up -d --force-recreate api worker frontend
```

Run the commands one at a time. If migration fails, leave the application stopped
and investigate before continuing. The initial Compose startup also blocks the
API and worker if migrations fail.

## Saved history and restarts

Submit a scan and keep its ID. Retrieve the scan and findings, then recreate the
application containers without deleting their volumes:

```bash
docker compose --env-file .env up -d --force-recreate api worker
```

The scan, findings, SBOM bytes, and saved evaluations should still be available. For host-based development,
stop and restart the API process instead. You can also restart PostgreSQL:

```bash
docker compose --env-file .env restart db
docker compose --env-file .env up -d --wait db
```

Repeat both GET requests with the same ID. This was checked locally: the scan and
its findings remained available after both application and database restarts.
The development database stores its files in the Compose-managed `postgres_data`
named volume. Stopping or removing its container keeps that volume:

```bash
docker compose --env-file .env --profile test down
```

**To deliberately delete all local development history, SBOMs, policies, and evaluations**, remove the volume:

```bash
docker compose --env-file .env --profile test down --volumes
```

This reset also removes queued work and the Trivy cache. Start the stack again
with `up -d --build`; the migration service recreates the schema. The test database
uses temporary storage and loses its contents when its container stops.

The health endpoint checks only that the API process responds. It does not check
PostgreSQL, Redis, or a worker, so it can return 200 while submissions fail or
scans wait in the queue.

## Queue storage and retries

A local Redis service is available in Compose. Start it and check its connection:

```bash
docker compose --env-file .env up -d --wait redis
docker compose --env-file .env exec redis redis-cli ping
```

The connection check should return `PONG`. Redis listens on localhost port 6380
on the host and port 6379 inside its container. Set REDIS_PORT and the port in
REDIS_URL together if you need a different host port.

Redis keeps its active data in memory and writes an append-only log to the
`redis_data` named volume, with disk synchronization every second. Restarting or
recreating the container keeps that volume. `down --volumes` removes both Redis
queue data and PostgreSQL scan history. PostgreSQL remains the source of saved
scan results.

The worker allows two retries after the first attempt, with delays of 5 and
15 seconds. Temporary registry unavailability, rate limits, and scanner timeouts
qualify. Invalid references, malformed reports, and other classified permanent
failures are saved as failed without repeating the scan.

The worker runs RQ's scheduler for delayed retries. Its optional `--burst` mode
exits when the queue is empty and does not wait for future retries; use the
normal long-running command for the application.

A scan that reaches the job's 10-minute limit, or whose process is killed while the
worker keeps running, is saved as failed. It is not repeated automatically; scan the
image again.

PostgreSQL and Redis do not share a transaction. A crash between their writes can
leave a queued scan without a job, and a worker that stops in the middle of a scan
can leave it running. Redis's once-per-second disk synchronization can also lose
recent queue writes during a hard crash. There is no automatic reconciliation yet.

## Recover an interrupted scan

Stop **all** scan workers and confirm their job children and scanner subprocesses
have stopped. Keep them stopped throughout recovery, and run one recovery
command at a time. Inspect the scan ID first: recovery accepts only queued or
running Trivy attempts with no saved image, findings, or SBOM outcome.

For the container setup:

```bash
docker compose --env-file .env stop worker
docker compose --env-file .env ps -a worker
docker compose --env-file .env run --rm --no-deps worker \
  python -m app.jobs.recovery SCAN_UUID --workers-stopped
```

The normal worker must show as stopped before recovery. Stop any host workers
or other worker containers too. The one-off recovery container uses the worker
image and configuration; `--no-deps` prevents it from starting dependencies.
Only after recovery succeeds, start the normal worker:

```bash
docker compose --env-file .env start worker
```

For a host-based worker, stop its processes and use:

```bash
uv run --env-file .env python -m app.jobs.recovery SCAN_UUID --workers-stopped
```

Replace SCAN_UUID with the existing ID. The command resets the attempt to queued,
removes a matching old RQ job and its execution metadata, and submits a new job
with the same ID and a fresh retry budget. Then restart the worker and
retrieve that same ID through the API. Completed and failed scans are refused.

Recovery also refuses while Redis still lists a scan worker. A crashed worker
can leave a registration until it expires; absence of a registration does not
prove its processes have stopped. If recovery loses contact with a service,
inspect the scan and rerun the command with workers still stopped.

We verified a submission waiting while the worker was stopped, then completing
with real findings after restart. We also recovered a deliberately created
running record with no active scanner. That second exercise simulated an
interruption; it did not kill a live scan. See the
[background job notes](architecture/jobs.md) for failure windows and guards.

## Container logs and troubleshooting

```bash
docker compose --env-file .env ps -a
docker compose --env-file .env logs --tail=40 api worker migrate
docker compose --env-file .env logs -f worker
```

`--tail=40` shows the last 40 lines per service and exits. `-f` follows new output;
Ctrl+C stops the log viewer without stopping the worker. Application events are
JSON with time, level, logger, and message. Scan/job events include `scan_id` and
`job_id` where available, so the same UUID connects submission with execution.
RQ and Uvicorn access logs retain their native formats. `job_finished` means the
job function returned; check the saved scan status for its actual outcome.

- **API or worker never starts:** check `db`, `redis`, and `migrate` status and
  logs. `migrate` must exit successfully. An exited migration container is normal.
- **Scans stay queued:** check the worker is running and healthy. `/health` only
  checks the API process; it does not verify Redis, PostgreSQL, or worker readiness.
- **First scan is slow:** Trivy may be downloading its database. Worker logs
  show lifecycle events, but scanner download progress is captured internally
  and is not streamed into those logs. Recreating the worker retains its cache;
  future updates still need downloads.
- **Worker is unhealthy after the computer slept:** its registration expires during a
  long sleep. The worker registers again at its next check-in, normally within
  75 seconds of waking. A scan that was running when the computer went to sleep can be
  saved as failed after waking, because the time asleep counts towards its limit.
- **A scan stays running after an interruption:** inspect it and follow manual
  recovery above. Restarting a container does not automatically repair the row.
- **Worker refuses to restart after a forced stop:** the fixed worker name can
  still be registered in Redis. Confirm the old container and its processes are
  stopped, allow the registration to expire, then start the worker again. Do not
  delete registrations while a worker might still be alive.
- **Cache permission errors:** stop all workers, then repair only the cache
  directory ownership using the worker image:

  ```bash
  docker compose --env-file .env stop worker
  docker compose --env-file .env run --rm --no-deps --user 0 worker \
    chown -R 10001:10001 /var/cache/trivy
  docker compose --env-file .env start worker
  ```

  The repair command runs as root once; normal worker execution remains non-root.
  It preserves cached data rather than deleting the volume.

Compose gives the worker up to 650 seconds to stop gracefully, longer than its
600-second job timeout. Wait for stop to finish before recovery. A forced stop or
Docker engine crash can interrupt work and leave stale registrations. Do not
start workers during recovery; there is no automatic recovery or exactly-once
guarantee.

Image builds, cached layers, PostgreSQL data, and Trivy's database all consume
Docker disk space. Trivy also needs temporary space and memory for image contents.
The initial database download in the host demonstration was about 119 MiB; that
is not a bound on cache size or total storage. This is a local development setup,
and no universal RAM/disk minimum or production capacity has been established.
A disposable fresh-volume run on Docker configured with 10 CPUs and
7.75 GiB of memory completed its first scan in about 57.3 seconds,
including the database download. This is one observed run, not a sizing target.

Container checks verified a real scan, retained findings after application
container replacement, queued work completing after worker restart, recovery
of a simulated interrupted scan, and completion of an active scan before a
graceful worker stop returned. A separate fresh-volume stack also verified
busy-worker health, one-off recovery,
retry/scheduling fixtures in the worker image, migration reruns, and retained data
and cache after restarts. The recovery exercises did not kill a live scan.
The [container notes](architecture/containers.md) describe the runtime layout
and remaining verification limits.
