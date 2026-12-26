import { expect, it, vi } from 'vitest';
import {
  packagePage,
  sampleFinding,
  samplePackage,
  scanId,
} from '../../tests/fixtures';
import { json } from '../../tests/policyFixtures';
import { allPages } from './client';
import { listEvaluations } from './evaluations';
import { listPackageFindings, listPackages } from './scans';

function respond(body: unknown) {
  const fetcher = vi.fn(async (url: string) => {
    void url;
    return json(body);
  });
  vi.stubGlobal('fetch', fetcher);
  return () =>
    Object.fromEntries(
      new URL(fetcher.mock.calls[0][0], 'http://dashboard.test').searchParams,
    );
}

it('asks for one page of packages and only the filters in use', async () => {
  const query = respond(packagePage([samplePackage]));
  await listPackages(
    scanId,
    { limit: 20, offset: 40 },
    { severity: 'HIGH', hasFix: true },
  );
  expect(query()).toEqual({
    limit: '20',
    offset: '40',
    severity: 'HIGH',
    has_fix: 'true',
  });
});
it('leaves out filters that are not in use', async () => {
  const query = respond(packagePage([]));
  await listPackages(scanId, { limit: 20, offset: 0 }, { hasFix: false });
  expect(query()).toEqual({ limit: '20', offset: '0' });
});
it('asks for the findings of exactly one package, most severe first', async () => {
  const query = respond({ ...packagePage([]), facets: undefined });
  await listPackageFindings(
    scanId,
    { ...samplePackage, package_name: 'a&b=c #1' },
    { limit: 20, offset: 0 },
    {},
  );
  expect(query()).toEqual({
    limit: '20',
    offset: '0',
    sort: 'severity',
    package_type: 'alpine',
    package_name: 'a&b=c #1',
    installed_version: '1.36.1-r15',
  });
});
it.each([
  ['a script', 'javascript:alert(1)'],
  ['a number', 7],
  ['nothing', undefined],
])('keeps the page of findings when a link is %s', async (_, reference_url) => {
  respond({
    ...packagePage([{ ...sampleFinding, reference_url }, sampleFinding]),
  });
  const { items } = await listPackageFindings(
    scanId,
    samplePackage,
    { limit: 20, offset: 0 },
    {},
  );
  expect(items.map((item) => item.reference_url)).toEqual([
    null,
    sampleFinding.reference_url,
  ]);
});
it('reads decisions in the order that puts the leading one first', async () => {
  const query = respond({ items: [], total: 0, limit: 100, offset: 0 });
  await listEvaluations(scanId);
  expect(query()).toEqual({ limit: '100', offset: '0', sort: 'leading' });
});
it('reads every page of a long list, and stops when a page is empty', async () => {
  const load = vi.fn(async ({ offset }: { offset: number }) => ({
    items:
      offset < 200 ? Array.from({ length: 100 }, (_, i) => offset + i) : [],
    total: 230,
  }));
  expect(await allPages(load)).toHaveLength(200);
  expect(load.mock.calls.map(([request]) => request.offset)).toEqual([
    0, 100, 200,
  ]);
});
