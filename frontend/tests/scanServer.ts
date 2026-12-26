import { vi } from 'vitest';
import type { PolicyVersionRecord } from '../src/api/types';
import {
  completedScan,
  emptySbom,
  findingsResponse,
  packagesResponse,
  sampleFindings,
} from './fixtures';
import { json, page, policy, version } from './policyFixtures';

type Answer = Response | Promise<Response>;
type Handler = (url: URL, options: RequestInit) => Answer;
export interface ScanResponses {
  scan: Handler;
  evaluations: Handler;
  check: Handler;
  policies: Handler;
  versions: Record<string, PolicyVersionRecord[]> | Handler;
  packages: Handler;
  findings: Handler;
  sbom: Handler;
  download: Handler;
}
/** Answer every request of the scan page. Change `responses` during a test. */
export function scanServer(overrides: Partial<ScanResponses> = {}) {
  const responses: ScanResponses = {
    scan: () => json(completedScan),
    evaluations: () => page([]),
    check: () => json({}, 503),
    policies: () => page([policy]),
    versions: { [policy.policy_id]: [version] },
    packages: ({ searchParams }) =>
      json(packagesResponse(sampleFindings, searchParams)),
    findings: ({ searchParams }) =>
      json(findingsResponse(sampleFindings, searchParams)),
    sbom: () => json(emptySbom),
    download: () => json({}, 503),
    ...overrides,
  };
  const requests: { method: string; url: URL; body?: unknown }[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string, options: RequestInit) => {
      const url = new URL(input, 'http://dashboard.test');
      const method = options.method ?? 'GET';
      requests.push({
        method,
        url,
        body: options.body ? JSON.parse(String(options.body)) : undefined,
      });
      const path = url.pathname;
      if (path.endsWith('/evaluations'))
        return method === 'POST'
          ? responses.check(url, options)
          : responses.evaluations(url, options);
      if (path.endsWith('/packages')) return responses.packages(url, options);
      if (path.endsWith('/findings')) return responses.findings(url, options);
      if (path.endsWith('/sbom/metadata')) return responses.sbom(url, options);
      if (path.endsWith('/sbom')) return responses.download(url, options);
      if (path === '/api/v1/policies') return responses.policies(url, options);
      if (path.endsWith('/versions'))
        return typeof responses.versions === 'function'
          ? responses.versions(url, options)
          : page(responses.versions[path.split('/')[4]] ?? []);
      if (path === '/api/v1/scans') return page([]);
      return responses.scan(url, options);
    }),
  );
  return {
    responses,
    requests,
    /** The query of every request to one endpoint. */
    queries: (ending: string) =>
      requests
        .filter(({ url }) => url.pathname.endsWith(ending))
        .map(({ url }) => Object.fromEntries(url.searchParams)),
    posts: () => requests.filter(({ method }) => method === 'POST'),
  };
}
