# ContainerGuard dashboard

The browser interface lives here. The Scans view submits real image scans and
shows paginated saved history, with explicit refresh and links to each scan.
The scan page follows progress, then answers first: does the image meet your
policy, why, and what to do next. Below the answer it lists vulnerable packages
with their fixes, the saved policy checks, and the scan record with the
downloadable software list (SBOM). The Policies view manages policies and their
immutable versions.

## Run locally

Use Node 24. The repository keeps its frontend packages local, so there is no
need to install Vite or React globally. If you use nvm, run `nvm use` from this
folder; `.nvmrc` selects Node 24.

From the repository root:

```bash
npm --prefix frontend ci
npm --prefix frontend run dev
```

Open <http://127.0.0.1:5173>. The development server uses that exact port and
fails if another process already occupies it.

Keep the API running on port 8000 when trying features that load data. Requests
to `/api/` pass through Vite to `http://127.0.0.1:8000`, keeping the path intact.
The browser talks to one origin; Vite forwards API traffic to FastAPI. Set
`API_PROXY_TARGET` in the server's environment if your local API uses another
address. This setting is not included in browser assets.

`npm run build` creates static files in `dist/`. Those files do not contain a
server: Vite's development proxy is only active during development. The Compose frontend server uses Nginx to serve these files and proxy API
requests; see the Compose instructions below.

## Checks

Run these from the repository root:

```bash
npm --prefix frontend run lint
npm --prefix frontend run format:check
npm --prefix frontend run typecheck
npm --prefix frontend test
npm --prefix frontend run build
```

Tests use fixture responses rather than submitting real image scans. Commit
`package-lock.json` alongside `package.json`; leave `node_modules` and `dist`
local. Direct dependency versions are exact and the lockfile records the full
installed dependency tree.

## Where things live

- `src/app/`: shared layout and routes. `main.tsx` supplies the browser router;
  component tests supply a memory router.
- `src/api/`: endpoint functions, response contracts, validation, request
  deadlines, cancellation, and safe errors. Unvalidated JSON stays `unknown`;
  Zod validates it before a screen receives a typed value. Downloads use a
  separate helper that preserves the saved bytes.
- `src/features/scans/`: image submission, saved history, and the scan page.
  `useScanDetails` follows the scan's status. `answer.ts` decides what the box at
  the top says; the wording of policies, packages, dates, and numbers is in
  `policyWording.ts`, `packageWording.ts`, and `format.ts`. `CompletedScan` holds
  the tabs. The saved policy checks, the first page of packages, and the software
  list's metadata load with the page, whichever tab is open. Each package's
  vulnerabilities load when you open it. Requests are cancelled when you leave a view; late responses cannot replace
  the current page.
- `src/features/policies/`: paginated policies and version history, creation
  forms, reusable rule fields, and saved rule summaries.
- `src/hooks/`: loading data and showing the current time.
- `src/components/`: shared pagination, tabs, icons, status labels, and the
  message with **Try again** for a part that did not load.
- `src/styles/`: shared colors, spacing, typography, and keyboard focus styles.
- `tests/`: test setup and reusable fixture data.

A component describes one part of the interface. Props are the values passed
into a component by its parent. TypeScript checks those values during
development; runtime response validation checks what actually arrives from
FastAPI. Both checks matter because TypeScript cannot control a network response.

## Try a scan

Make sure the API and worker containers are running. In the Scans view, enter
`docker.io/library/alpine:3.20.0` and choose **Submit scan**. The API saves the
submission and queues its work; the browser opens the returned scan ID and
follows its status automatically. A completed scan means processing finished,
not that the image has no vulnerabilities. The **Details** tab shows the saved
digest, platform, scanner version, and times in your own time zone. Copy actions
preserve the entire ID or digest.

**Scan again** and **Scan a newer version** open the Scans view with the image
already filled in (`/scans?image=…`). Nothing is submitted until you choose
**Submit scan**.

History loads one page at a time. Its `limit` and `offset` are stored in the URL,
so a refresh or shared local link opens the same page. Changing the page size
returns to the beginning. History does not poll automatically.

If a submission's response is lost, the server might still have saved it. The
form keeps your input and offers a history refresh; it never retries the POST
automatically. Check history before submitting the same request again.

## Status observation

Only the scan page checks status automatically. It waits three seconds after an
unfinished scan response before making the next request, so slow requests do not
overlap. The wait grows to 5 seconds after one minute, 15 seconds after five
minutes, and 60 seconds after half an hour. Checking stops when the scan
completes or fails, or when it no longer exists. Individual requests have a
fifteen-second timeout. A hidden tab makes no requests and checks at once when
you return to it.

If a check fails after the scan was loaded once, the page says when it lost
contact, keeps the last loaded status, and keeps trying. It updates by itself
after it reconnects. If the first request fails, the page stops and offers
**Try again**. An API outage does not mean the scan itself failed. Legacy sample records are explicitly marked
as fictional.

Leaving the page cancels its requests and timers. This cancels browser
observation only: it does not cancel the worker's job or change the saved scan
status. Refreshing this view never submits another scan.

A scan that is still waiting or running after 30 minutes gets an explanation and
a pointer to
[recovering an interrupted scan](../docs/running.md#recover-an-interrupted-scan).

## Review findings and the SBOM

The **Vulnerabilities** tab lists one row per vulnerable package, most severe
first. Filter by severity or by **Has a fix**; filtering and pagination happen in
the API, and the number on each filter counts all matching findings, not just the
visible rows. The numbers count saved findings, so the same CVE counts again for
each package it affects and for each place where that package is installed. Open a
package to load its vulnerabilities, 20 at a time. **Next page** and
**Previous page** take you to the start of the list.

The URL keeps the open tab, the filters, and the page. Changing a filter returns
to the first page. An unfinished or failed scan gets an explanation instead of an
empty list that could suggest it has no findings. So does a scan in which the
scanner recognised no packages: that is not a clean result.

The **Details** tab shows the software list's metadata. The list itself is loaded
only when you choose **Download software list**. The tab says when the list was not saved or could not be
made. That is separate from the scan itself and does not hide vulnerability
findings. Likewise, a request error in one part leaves the others available.

Downloads use `<scan-id>.cdx.json` and preserve the original saved bytes. After
downloading, compare the file's checksum with **Software list checksum** in the
view:

```bash
shasum -a 256 "$HOME/Downloads/<scan-id>.cdx.json"
```

Replace `<scan-id>` with the saved UUID and use your browser's actual download
location if it differs. Temporary browser download URLs are released afterward.
Neither changing a filter nor downloading an artifact submits another scan.

## Create a policy and version

Open **Policies**, choose **Create policy**, and enter a unique name. Policy
names are trimmed and must contain 1–100 characters. Set the CRITICAL and HIGH
limits, choose whether to require an SBOM, and explicitly choose **Fail** or
**Ignore** for findings whose severity is UNKNOWN. Saving creates version 1.

Select a saved policy to see its version history. The **Create new version**
form saves another set of rules; it never edits the earlier version. Its fields
start with defaults for the new version, so review every value before saving.
Each saved version shows its own ID, creation time in UTC, and recorded rules.
After a save, the view opens the returned policy and highlights its new version.

The policy and version lists have independent pagination, with their page state
and selected policy in the URL. Neither list starts automatic polling. Adding
a version refreshes version history without reloading the unrelated policy
list. Creating a policy refreshes the policy list and opens its first version.

The form uses controlled inputs: React state holds each value, and changing an
input updates that state. Thresholds stay as strings while typing so a blank
field remains blank. On submission, validation first checks for decimal whole
numbers between 0 and 2,147,483,647, then converts accepted values into JSON
numbers. The checkbox supplies a boolean directly. A blank UNKNOWN action is
rejected rather than silently choosing a policy behavior.

Failed requests preserve the input. Duplicate-name and validation responses
identify the affected fields. If the save response is lost, check saved
policies or versions before submitting again: the server may already have
saved the request. The browser never automatically retries a creation POST.

### Policy evaluations

Open a completed real scan and choose a policy in the box at the top or in the
**Policy checks** tab. A policy you haven't used for this scan comes first, with
its newest version; if it has older versions, a second menu offers them. The rules
are shown with the menu, and nothing is submitted until you press
**Check against policy**. A version that already has a result shows that result
instead of the button.

The box at the top leads with the decision that needs attention: a failed check
before one without an answer, and that before a pass. It is green only for a pass
on the policy's newest version, from a scan of 30 days or less. Whatever the
result, the box also says when the operating system no longer gets security
updates or that was not recorded, when the policy allows critical, high or
unknown-severity vulnerabilities that the scan found, when the scan is more than
30 days old, and when the policy has a newer version. It suggests one next step.
While any current check has no answer, that step is to scan the image again, even
when a failed check leads the box.

Results of other policies follow in the same box. Each one says when its policy
has changed since the check. When the leading policy isn't met, a policy that is
met also says which vulnerabilities it allows. Neither applies when a check has no
answer: the box then only names the version, if it isn't the newest one.

- "Doesn't meet" means that at least one rule failed: there are more
  vulnerabilities than the policy allows, or it requires a software list and the
  scan has none.
- "No answer" means the saved evidence could not be evaluated, which is neither a
  pass nor a fail. It differs from a failed HTTP request. Every check of a scan uses
  the same saved evidence, so the box then says not to rely on any other result
  either, and no pass is green. A failed check still leads the box, with the same
  warning about its own result.
- "Nothing to check" means the scanner recognised no packages in the image. That
  is not a pass or a fail either.

The tab lists every saved check with the result for each rule. Its passes follow
the same rule as the box: one that no longer counts says "Met" in grey, not
"Meets" in green, and so do its rules. When the scan is more than 30 days old,
the date of each check is followed by the scan's age. On such a scan, or when
another check has no answer, the rules that a failed check did meet are grey too.

Later policy versions do not rewrite saved checks. **A newer version exists**
marks a check whose policy has changed since. **Made under older rules** marks a
pass from before images without recognised packages were left without a result.
Don't rely on it.

Checking the same scan and version again returns the original decision, unless
ContainerGuard's own way of deciding has changed since. Then a new decision is
saved, and the original stays in the list. If the reply to a check is lost, the
page reads the saved checks once more and shows the result if it is there. If a
check fails after you chose another policy, the message names the policy and
version that failed. It goes away when a new check starts.

### Run the built dashboard with Compose

From the repository root:

```sh
docker compose --env-file .env.example up -d --build frontend
```

Open http://127.0.0.1:8080. This uses the built assets and proxies API requests
through Nginx. The Vite development server at 5173 is separate; changes to source
require rebuilding the frontend image here. Use `.env` in that command if it is
your customized configuration. `FRONTEND_PORT` changes the host dashboard port.

```sh
docker compose --env-file .env.example ps frontend api worker
```

Frontend health checks the static server only. If the API is down, dashboard API
requests show an error even while the frontend container is healthy. Reload a
direct scan link to verify that client routes work through the static server.

### Browser workflow tests

From the repository root, install the browser once and run the suite:

```sh
npm --prefix frontend exec -- playwright install chromium
npm --prefix frontend run test:e2e
```

Playwright starts its own server on **4173**, leaving your development server on
5173 and Compose dashboard on 8080 alone. Port 4173 must be free. The tests use
fixed API responses and reject unexpected API requests; they never submit work
to your real database, Redis queue, or public registries. API interception covers
only `/api/v1/`, so the browser still loads the actual React app and assets.

The suite checks scan submission/progress, reconnecting, filtering/paging, exact
SBOM download bytes, policy creation/version history, policy checks, direct-route
reload, keyboard use of tabs and packages, text contrast and size, touch target
size, and narrow-screen overflow. It also checks malformed/missing/unavailable
API responses, failed SBOM generation, and evaluation
errors. These are browser tests against fixtures; live persistence and Nginx
routing remain separate Compose checks. The keyboard/layout checks are focused
checks, not a complete accessibility audit.

GitHub Actions has a separate frontend job using Node 24, locked packages,
lint/format/types, component tests, build, and Chromium browser workflows. It
installs the [browser and Linux dependencies](https://playwright.dev/docs/ci)
for the locked Playwright version. Both jobs use read-only repository permissions.
Tests do not retry automatically. Local failure screenshots and traces are in
`frontend/test-results/`, which stays out of Git and the Docker build context.
