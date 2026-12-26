import { policy, version } from './policyFixtures';
import type {
  EvaluationRecord,
  Finding,
  ScanDetails,
  Severity,
} from '../src/api/types';

export const scanId = 'ff4599e5-4e9f-44c7-bbc2-e02db78bc008';
export function counts(
  CRITICAL = 0,
  HIGH = 0,
  MEDIUM = 0,
  LOW = 0,
  UNKNOWN = 0,
) {
  return { CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN };
}
export const completedScan: ScanDetails = {
  scan_id: scanId,
  image_reference: 'docker.io/library/alpine:3.20.0',
  status: 'completed',
  created_at: '2026-10-09T19:29:47.963557Z',
  started_at: '2026-10-09T19:29:48.992129Z',
  completed_at: '2026-10-09T19:29:58.036873Z',
  digest:
    'sha256:216266c86fc4dcef5619930bd394245824c2af52fd21ba7c6fa0e618657d4c3b',
  platform: 'linux/amd64',
  scanner_name: 'trivy',
  scanner_version: '0.75.0',
  scanner_database_metadata: {
    Version: 2,
    UpdatedAt: '2026-10-09T19:06:47.421531537Z',
  },
  error_details: null,
  failure_code: null,
  package_count: 16,
  operating_system: {
    family: 'alpine',
    version: '3.20.0',
    support_ended: false,
  },
  vulnerabilities: { total: 3, with_fix: 1, counts: counts(1, 0, 2) },
  mock: false,
};
/** What the API has saved before a scan has a result. */
export const unfinishedScan: ScanDetails = {
  ...completedScan,
  status: 'running',
  completed_at: null,
  digest: null,
  platform: null,
  scanner_version: null,
  scanner_database_metadata: null,
  package_count: null,
  operating_system: null,
  vulnerabilities: null,
};
export const failedScan: ScanDetails = {
  ...unfinishedScan,
  status: 'failed',
  completed_at: completedScan.completed_at,
  failure_code: 'image_not_found',
  error_details:
    'image_not_found: Image or tag was not found, or is not public',
};
/** The code is null when the saved text doesn't start with a known one. */
export function withFailure(
  scan: ScanDetails,
  failure_code: string | null,
): ScanDetails {
  return {
    ...scan,
    failure_code,
    error_details: `${failure_code ?? 'Unknown'}: The attempt failed`,
  };
}
/** Early versions saved made-up findings, without a scanner. */
export const sampleScan: ScanDetails = {
  ...completedScan,
  digest: null,
  platform: null,
  scanner_name: null,
  scanner_version: null,
  scanner_database_metadata: null,
  package_count: null,
  operating_system: null,
  mock: true,
};

export const availableSbom = {
  scan_id: scanId,
  status: 'available',
  format: 'CycloneDX',
  format_version: '1.7',
  scanner_version: '0.75.0',
  pinned_reference: 'docker.io/library/alpine@' + completedScan.digest,
  digest: completedScan.digest,
  platform: 'linux/amd64',
  size_bytes: 25482,
  sha256: '7fea9c7426f5309f8e0621e738c2a19af694817b8ccd113aac00ece1afb18742',
  created_at: completedScan.completed_at,
  error_code: null,
  error_details: null,
};
export const emptySbom = {
  ...availableSbom,
  status: 'not_generated',
  format: null,
  format_version: null,
  scanner_version: null,
  pinned_reference: null,
  digest: null,
  platform: null,
  size_bytes: null,
  sha256: null,
  created_at: null,
};
export function failedSbom(error_code: string) {
  return {
    ...emptySbom,
    status: 'failed',
    created_at: completedScan.completed_at,
    error_code,
    error_details: 'SBOM generation failed',
  };
}
export const sampleFinding: Finding = {
  vulnerability_id: 'CVE-2023-42364',
  package_type: 'alpine',
  package_name: 'busybox',
  package_path: null,
  installed_version: '1.36.1-r15',
  fixed_version: null,
  severity: 'MEDIUM',
  title: 'Example finding',
  reference_url: 'https://avd.aquasec.com/nvd/cve-2023-42364',
};
/** The findings that `completedScan` counts. */
export const sampleFindings: Finding[] = [
  {
    ...sampleFinding,
    vulnerability_id: 'CVE-2024-1',
    severity: 'CRITICAL',
    fixed_version: '1.36.1-r29',
  },
  sampleFinding,
  { ...sampleFinding, vulnerability_id: 'CVE-2023-42365' },
];
export const samplePackage = {
  package_type: 'alpine',
  package_name: 'busybox',
  installed_version: '1.36.1-r15',
  counts: counts(1, 0, 2),
  total: 3,
  with_fix: 1,
  fix_versions: ['1.36.1-r29'],
  fixed_version: '1.36.1-r29' as string | null,
  locations: [] as string[],
};
export function packagePage(items: unknown[], overrides: object = {}) {
  return {
    items,
    total: items.length,
    limit: 20,
    offset: 0,
    facets: { counts: counts(1, 0, 2), total: 3, with_fix: 1 },
    mock: false,
    ...overrides,
  };
}

const severityOrder: Severity[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
];
export function summarize(findings: Finding[]) {
  const found = counts();
  for (const { severity } of findings) found[severity] += 1;
  return {
    counts: found,
    total: findings.length,
    with_fix: findings.filter((item) => item.fixed_version !== null).length,
  };
}
function distinct(values: (string | null)[]) {
  return [...new Set(values.filter((value) => value !== null))].sort();
}
function pageOf<T>(items: T[], query: URLSearchParams) {
  const limit = Number(query.get('limit'));
  const offset = Number(query.get('offset'));
  return {
    items: items.slice(offset, offset + limit),
    total: items.length,
    limit,
    offset,
    mock: false,
  };
}
const filtersOf = (query: URLSearchParams) => ({
  bySeverity: ({ severity }: Finding) =>
    !query.has('severity') || severity === query.get('severity'),
  byFix: ({ fixed_version }: Finding) =>
    !query.has('has_fix') ||
    (fixed_version !== null) === (query.get('has_fix') === 'true'),
});
/** Group, filter and count findings the way the packages endpoint does. */
export function packagesResponse(findings: Finding[], query: URLSearchParams) {
  const { bySeverity, byFix } = filtersOf(query);
  const groups = new Map<string, Finding[]>();
  for (const item of findings.filter(bySeverity).filter(byFix)) {
    const key = [
      item.package_type,
      item.package_name,
      item.installed_version,
    ].join('\n');
    groups.set(key, [...(groups.get(key) ?? []), item]);
  }
  const packages = [...groups.values()].map((items) => {
    const { package_type, package_name, installed_version } = items[0];
    const fix_versions = distinct(items.map((item) => item.fixed_version));
    return {
      package_type,
      package_name,
      installed_version,
      ...summarize(items),
      fix_versions,
      fixed_version: fix_versions.length === 1 ? fix_versions[0] : null,
      locations: distinct(items.map((item) => item.package_path)),
    };
  });
  packages.sort((a, b) => {
    const level = severityOrder.find((key) => a.counts[key] !== b.counts[key]);
    if (level) return b.counts[level] - a.counts[level];
    return a.package_name < b.package_name ? -1 : 1;
  });
  const withFixFilter = summarize(findings.filter(byFix));
  return {
    ...pageOf(packages, query),
    // Each filter's own counts ignore that filter.
    facets: {
      counts: withFixFilter.counts,
      total: withFixFilter.total,
      with_fix: summarize(findings.filter(bySeverity)).with_fix,
    },
  };
}
/** The findings of one package, most severe first. */
export function findingsResponse(findings: Finding[], query: URLSearchParams) {
  const { bySeverity, byFix } = filtersOf(query);
  const matching = findings
    .filter(bySeverity)
    .filter(byFix)
    .filter(
      (item) =>
        item.package_type === query.get('package_type') &&
        item.package_name === query.get('package_name') &&
        item.installed_version === query.get('installed_version'),
    );
  matching.sort(
    (a, b) =>
      severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) ||
      Number(a.fixed_version === null) - Number(b.fixed_version === null) ||
      (a.vulnerability_id < b.vulnerability_id ? -1 : 1),
  );
  return pageOf(matching, query);
}

/** A saved check: the rules follow from the findings and the policy. */
export function evaluation(
  overrides: Partial<EvaluationRecord> & { hasSbom?: boolean } = {},
): EvaluationRecord {
  const { hasSbom = true, ...record } = overrides;
  const rules = record.rule_snapshot ?? version.rules;
  const found = record.counts ?? counts();
  const rows: EvaluationRecord['rules'] = [
    {
      rule_id: 'max_critical',
      passed: found.CRITICAL <= rules.max_critical,
      actual: found.CRITICAL,
      expected: rules.max_critical,
      reason: `CRITICAL count ${found.CRITICAL <= rules.max_critical ? 'is within' : 'exceeds'} the allowed maximum.`,
    },
    {
      rule_id: 'max_high',
      passed: found.HIGH <= rules.max_high,
      actual: found.HIGH,
      expected: rules.max_high,
      reason: `HIGH count ${found.HIGH <= rules.max_high ? 'is within' : 'exceeds'} the allowed maximum.`,
    },
    {
      rule_id: 'require_sbom',
      passed: hasSbom || !rules.require_sbom,
      actual: hasSbom,
      expected: rules.require_sbom,
      reason: !rules.require_sbom
        ? 'An SBOM is not required by this policy.'
        : `The required SBOM is ${hasSbom ? 'available' : 'unavailable'}.`,
    },
    {
      rule_id: 'unknown_severity_action',
      passed: rules.unknown_severity_action === 'ignore' || !found.UNKNOWN,
      actual: found.UNKNOWN,
      expected: rules.unknown_severity_action,
      reason:
        rules.unknown_severity_action === 'ignore'
          ? 'UNKNOWN findings are ignored by this policy.'
          : found.UNKNOWN
            ? 'UNKNOWN findings are not allowed by this policy.'
            : 'No UNKNOWN findings were found.',
    },
  ];
  const outcome =
    record.outcome ?? (rows.every((rule) => rule.passed) ? 'passed' : 'failed');
  return {
    evaluation_id: 'db57c3d1-222f-47d5-a392-08081c878668',
    scan_id: scanId,
    policy_id: policy.policy_id,
    policy_name: policy.name,
    policy_version_id: version.policy_version_id,
    version_number: 1,
    current: true,
    latest_policy_version_id:
      record.policy_version_id ?? version.policy_version_id,
    latest_version_number: record.version_number ?? 1,
    rule_snapshot: rules,
    evaluator_version: 2,
    counts: found,
    rules: outcome === 'passed' || outcome === 'failed' ? rows : [],
    created_at: completedScan.completed_at!,
    error_code: outcome === 'error' ? 'invalid_evidence' : null,
    error_details: null,
    ...record,
    outcome,
  };
}

// Shared endpoint fixtures keep full-page tests on valid, independent responses.
export function evidenceFixture(url: string): unknown | undefined {
  if (url.includes('/sbom/metadata')) return emptySbom;
  const query = new URLSearchParams(url.split('?')[1]);
  if (url.includes('/packages?'))
    return packagesResponse(sampleFindings, query);
  if (url.includes('/findings?'))
    return findingsResponse(sampleFindings, query);
  return undefined;
}
