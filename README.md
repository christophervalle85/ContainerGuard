# ContainerGuard

[![CI](https://github.com/christophervalle85/ContainerGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/christophervalle85/ContainerGuard/actions/workflows/ci.yml)

ContainerGuard checks a public Docker image for known vulnerabilities and tells you
whether it meets the limits you set. It runs on your own computer with Docker.

![A scan of nginx:1.27 that doesn't meet its policy, with the reasons and the vulnerable packages](docs/images/dashboard.png)

- **Scan an image by name.** The tag is resolved to an exact digest, then
  [Trivy](https://trivy.dev/) scans that image without running it.
- **Get an answer first.** A policy sets how many critical and high vulnerabilities are
  acceptable. Each check says whether the image passes, why, and what to do next.
- **See what to fix.** Vulnerable packages are grouped, most severe first, with the
  versions that fix them.
- **Keep the evidence.** Findings, policy checks and a downloadable list of the image's
  software (a CycloneDX SBOM) are saved. Changing a policy makes a new version, so
  earlier decisions stay as they were.

## Run it locally

You need Git and Docker with Compose. Start Docker, then run:

```bash
git clone https://github.com/christophervalle85/ContainerGuard.git
cd ContainerGuard
cp .env.example .env
docker compose --env-file .env up -d --build
```

Open <http://127.0.0.1:8080> and scan `docker.io/library/nginx:1.27`. The first scan
takes longer because Trivy downloads its vulnerability database. The
[demo](docs/demo.md) is a short tour, and the API has interactive docs at
<http://127.0.0.1:8000/docs>.

To stop it and keep your scans:

```bash
docker compose --env-file .env down
```

## How it works

```mermaid
flowchart LR
    Browser[React dashboard / Nginx] --> API[FastAPI]
    API --> DB[(PostgreSQL)]
    API --> Queue[(Redis / RQ)]
    Queue --> Worker[RQ worker]
    Worker --> Registry[Docker Hub]
    Worker --> Trivy[Trivy: vulnerabilities + SBOM]
    Worker --> DB
```

A scan can take minutes, so the API saves the request, puts it in a queue and answers
straight away. A separate worker does the scanning. PostgreSQL holds the results, so they
survive restarts.

| Part | Built with |
| --- | --- |
| Dashboard | React, TypeScript, Vite, Nginx |
| API and worker | Python, FastAPI, SQLAlchemy, RQ |
| Storage | PostgreSQL, Redis |
| Scanning | Trivy |
| Checks | pytest, Vitest, Playwright, GitHub Actions |

## Design choices

- **A digest, not just a tag.** A tag can point to a different image tomorrow. Each scan
  records the exact image it looked at.
- **A failed scan is never a clean result.** Timeouts, unreadable reports and scans that
  were cut off are saved as failures with a reason.
- **Policy versions can't be edited.** Every saved check keeps the rules and counts it
  used, so it can still be explained later.
- **Its own images are checked too.** CI scans the dependencies and the three container
  images, and fails on any high or critical vulnerability.

The [architecture notes](docs/architecture/) explain these in more depth.

## Current limits

- It scans public Docker Hub images for `linux/amd64` only.
- It has no user accounts and is meant for one person on their own computer. Its ports
  are only reachable from that computer.
- There are no ready-made images to download yet, so Docker builds it from source.
- A clean scan means no known vulnerabilities were found. It doesn't prove that an image
  is safe.

### Recover an interrupted scan

A scan that is cut off is normally saved as failed, and you can scan the image again. If
the worker or Docker itself stopped during a scan, it can stay on "running". Follow the
[recovery steps](docs/running.md#recover-an-interrupted-scan).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Demo](docs/demo.md) | A short tour of the dashboard |
| [Running it](docs/running.md) | Settings, updates, recovery and troubleshooting |
| [Using the API](docs/api.md) | Endpoints, SBOM downloads and policy rules |
| [Developing](docs/development/guide.md) | Local setup, tests and where the code lives |
| [Dashboard](frontend/README.md) | How the browser interface works |
| [Architecture](docs/architecture/) | Design notes for each part |
| [Releases](docs/releases.md) | How ready-made images will be published and installed |
| [Verification](docs/development/verification.md) | What was tested, and when |

## License

ContainerGuard is available under the [MIT License](LICENSE).
