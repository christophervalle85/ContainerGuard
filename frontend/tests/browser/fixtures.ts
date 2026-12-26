import type {
  EvaluationRecord,
  Finding,
  PolicyRecord,
  PolicyVersionRecord,
  ScanDetails,
} from '../../src/api/types';
import { test as base, expect, type Route } from '@playwright/test';
import {
  availableSbom,
  completedScan as smallScan,
  evaluation,
  failedSbom,
  findingsResponse,
  packagesResponse,
  sampleFinding,
  scanId,
  summarize,
  unfinishedScan,
} from '../fixtures';
import { policy, version, secondVersion } from '../policyFixtures';
export { scanId, policy, version, secondVersion };
export const sbomBytes = '{ "bomFormat": "CycloneDX", "specVersion": "1.7" }\n';
const pad = (value: number) => String(value).padStart(2, '0');
/** 25 findings in the first of 45 packages, and one in each of the others. */
const findings: Finding[] = [
  ...Array.from({ length: 25 }, (_, index) => ({
    ...sampleFinding,
    package_name: 'package-01',
    vulnerability_id: `CVE-2023-${pad(index + 1)}`,
    severity: index === 0 ? ('CRITICAL' as const) : ('MEDIUM' as const),
    fixed_version: index < 5 ? '1.36.1-r29' : null,
  })),
  ...Array.from({ length: 44 }, (_, index) => ({
    ...sampleFinding,
    package_name: `package-${pad(index + 2)}`,
    severity: 'LOW' as const,
    fixed_version: index < 30 ? '2.0' : null,
  })),
];
const minutesAgo = (minutes: number) =>
  new Date(Date.now() - minutes * 60_000).toISOString();
/** Recent, because the page treats an old scan differently. */
export const completedScan: ScanDetails = {
  ...smallScan,
  created_at: minutesAgo(3),
  started_at: minutesAgo(2),
  completed_at: minutesAgo(1),
  vulnerabilities: summarize(findings),
};
/** The decision the API would save for this version. */
const decide = (record: PolicyVersionRecord, newest: PolicyVersionRecord) =>
  evaluation({
    counts: summarize(findings).counts,
    rule_snapshot: record.rules,
    policy_version_id: record.policy_version_id,
    version_number: record.version_number,
    latest_policy_version_id: newest.policy_version_id,
    latest_version_number: newest.version_number,
  });
export const failedCheck = decide(secondVersion, secondVersion);
export interface ApiState {
  scan: ScanDetails;
  evaluations: EvaluationRecord[];
  /** How long the saved checks take to load, in milliseconds. */
  checksDelay: number;
  /** The same for the versions of a policy. */
  versionsDelay: number;
  progressStartedAt: number | null;
  progress: boolean;
  posts: { path: string; body: unknown }[];
  error: 'malformed' | 'unavailable' | 'missing' | 'sbom' | 'capacity' | null;
  policies: PolicyRecord[];
  versions: PolicyVersionRecord[];
}
export const test = base.extend<{ api: ApiState }>({
  api: async ({ page }, use) => {
    const state: ApiState = {
      scan: completedScan,
      evaluations: [failedCheck],
      checksDelay: 0,
      versionsDelay: 0,
      progressStartedAt: null,
      progress: false,
      posts: [],
      error: null,
      policies: [policy],
      versions: [secondVersion, version],
    };
    const unhandled: string[] = [];
    await page.route('**/api/v1/**', async (route: Route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const offset = Number(url.searchParams.get('offset') ?? 0);
      const limit = Number(url.searchParams.get('limit') ?? 20);
      const send = (body: unknown, status = 200) =>
        route.fulfill({
          status,
          contentType: 'application/json',
          body: JSON.stringify(body),
        });
      const paged = (items: unknown[]) =>
        send({
          items: items.slice(offset, offset + limit),
          total: items.length,
          limit,
          offset,
        });
      if (request.method() === 'POST')
        state.posts.push({ path, body: request.postDataJSON() });
      if (state.error === 'unavailable')
        return route.fulfill({
          status: 502,
          contentType: 'text/html',
          body: 'Proxy unavailable',
        });
      if (path === `/api/v1/scans/${scanId}`) {
        if (state.error === 'missing')
          return send({ detail: 'Not found' }, 404);
        if (state.error === 'malformed') return send({ status: 'completed' });
        if (state.progress && state.progressStartedAt === null)
          state.progressStartedAt = Date.now();
        const elapsed = Date.now() - (state.progressStartedAt ?? Date.now());
        if (state.progress && elapsed < 4500)
          return send({
            ...unfinishedScan,
            status: elapsed < 1000 ? 'queued' : 'running',
            created_at: minutesAgo(0),
            started_at: minutesAgo(0),
          });
        return send(state.scan);
      }
      if (path === '/api/v1/scans') {
        if (request.method() === 'POST' && state.error === 'capacity')
          return send(
            { detail: 'Scan queue is full. Try again shortly.' },
            429,
          );
        if (request.method() === 'POST')
          return send(
            {
              scan_id: scanId,
              status: 'queued',
              status_url: `/api/v1/scans/${scanId}`,
            },
            202,
          );
        return paged([
          {
            scan_id: scanId,
            image_reference: completedScan.image_reference,
            status: 'completed',
          },
        ]);
      }
      if (path === `/api/v1/scans/${scanId}/packages`)
        return send(packagesResponse(findings, url.searchParams));
      if (path === `/api/v1/scans/${scanId}/findings`)
        return send(findingsResponse(findings, url.searchParams));
      if (path === `/api/v1/scans/${scanId}/sbom/metadata`)
        return send(
          state.error === 'sbom' ? failedSbom('sbom_timeout') : availableSbom,
        );
      if (path === `/api/v1/scans/${scanId}/sbom`)
        return route.fulfill({
          contentType: 'application/json',
          body: sbomBytes,
        });
      if (path === `/api/v1/scans/${scanId}/evaluations`) {
        if (request.method() !== 'POST') {
          await new Promise((done) => setTimeout(done, state.checksDelay));
          return paged(state.evaluations);
        }
        const { policy_version_id } = request.postDataJSON();
        const saved = decide(
          state.versions.find(
            (item) => item.policy_version_id === policy_version_id,
          )!,
          state.versions[0],
        );
        state.evaluations = [saved];
        return send(saved);
      }
      if (path === '/api/v1/policies') {
        if (request.method() === 'POST') {
          const body = request.postDataJSON();
          state.policies = [{ ...policy, name: body.name }];
          state.versions = [{ ...version, rules: body.rules }];
          return send(state.versions[0], 201);
        }
        return paged(state.policies);
      }
      const owner = state.policies.find(
        (item) => path === `/api/v1/policies/${item.policy_id}/versions`,
      );
      if (owner) {
        if (request.method() === 'POST') {
          const record = {
            ...secondVersion,
            rules: request.postDataJSON().rules,
          };
          state.versions = [record, ...state.versions];
          return send(record, 201);
        }
        await new Promise((done) => setTimeout(done, state.versionsDelay));
        return paged(
          state.versions.filter((item) => item.policy_id === owner.policy_id),
        );
      }
      unhandled.push(path);
      return route.abort();
    });
    await use(state);
    expect(
      unhandled,
      'Unexpected API calls must not reach live services',
    ).toEqual([]);
  },
});
export { expect };
