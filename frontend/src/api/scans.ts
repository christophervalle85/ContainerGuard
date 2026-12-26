import { parseResponse, pageQuery, requestJson } from './client';
import {
  scanAcceptedSchema,
  scanDetailsSchema,
  scanHistorySchema,
  findingPageSchema,
  packagePageSchema,
} from './types';
import type {
  ScanAccepted,
  ScanDetails,
  ScanHistory,
  ScanSubmission,
  FindingPage,
  PackagePage,
  PackageRecord,
  PageRequest,
  Severity,
} from './types';
export function submitScan(
  body: ScanSubmission,
  signal?: AbortSignal,
): Promise<ScanAccepted> {
  return requestJson(
    '/api/v1/scans',
    { method: 'POST', body: JSON.stringify(body), signal },
    (value) => parseResponse(scanAcceptedSchema, value),
  );
}
export function listScans(
  page: PageRequest,
  signal?: AbortSignal,
): Promise<ScanHistory> {
  return requestJson(`/api/v1/scans?${pageQuery(page)}`, { signal }, (value) =>
    parseResponse(scanHistorySchema, value),
  );
}
export function getScan(
  id: string,
  signal?: AbortSignal,
): Promise<ScanDetails> {
  return requestJson(
    `/api/v1/scans/${encodeURIComponent(id)}`,
    { signal },
    (value) => parseResponse(scanDetailsSchema, value),
  );
}
export interface FindingFilters {
  severity?: Severity;
  hasFix?: boolean;
}
function filterQuery(page: PageRequest, filters: FindingFilters) {
  const query = new URLSearchParams(pageQuery(page));
  if (filters.severity) query.set('severity', filters.severity);
  if (filters.hasFix) query.set('has_fix', 'true');
  return query;
}
export function listPackages(
  id: string,
  page: PageRequest,
  filters: FindingFilters,
  signal?: AbortSignal,
): Promise<PackagePage> {
  return requestJson(
    `/api/v1/scans/${encodeURIComponent(id)}/packages?${filterQuery(page, filters)}`,
    { signal },
    (value) => parseResponse(packagePageSchema, value),
  );
}
export function listPackageFindings(
  id: string,
  item: Pick<
    PackageRecord,
    'package_type' | 'package_name' | 'installed_version'
  >,
  page: PageRequest,
  filters: FindingFilters,
  signal?: AbortSignal,
): Promise<FindingPage> {
  const query = filterQuery(page, filters);
  query.set('sort', 'severity');
  query.set('package_type', item.package_type);
  query.set('package_name', item.package_name);
  query.set('installed_version', item.installed_version);
  return requestJson(
    `/api/v1/scans/${encodeURIComponent(id)}/findings?${query}`,
    { signal },
    (value) => parseResponse(findingPageSchema, value),
  );
}
