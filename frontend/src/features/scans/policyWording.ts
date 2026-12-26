import type {
  EvaluationRecord,
  PolicyRules,
  ScanDetails,
} from '../../api/types';
import { formatNumber, joinWords } from './format';
import type { CheckFailure, LateFailure } from './usePolicyCheck';

/** One sentence per policy, such as "Allows no critical and up to 5 high." */
export function describeRules(rules: PolicyRules) {
  const { max_critical, max_high } = rules;
  const limits = [
    max_critical === 0
      ? 'no critical'
      : `up to ${formatNumber(max_critical)} critical`,
    max_high === 0
      ? 'no high'
      : `${max_critical === 0 ? 'up to ' : ''}${formatNumber(max_high)} high`,
  ];
  if (rules.unknown_severity_action === 'fail')
    limits.push('no unknown severity');
  return `Allows ${joinWords(limits)}.${
    rules.require_sbom ? ' Requires a software list.' : ''
  }`;
}

/** The version that saves new decisions now, as in app/policies/evaluator.py. */
const CURRENT_EVALUATOR = 2;
/** Checking the same policy version again would return this decision. */
export function usesCurrentRules(evaluation: EvaluationRecord) {
  return evaluation.evaluator_version >= CURRENT_EVALUATOR;
}
/** The policy has changed since this check. */
export function hasNewerVersion(evaluation: EvaluationRecord) {
  return evaluation.policy_version_id !== evaluation.latest_policy_version_id;
}
/** The policy's name, with the version if that isn't the newest one. */
export function policyLabel(evaluation: EvaluationRecord) {
  return `“${evaluation.policy_name}”${
    hasNewerVersion(evaluation) ? ` version ${evaluation.version_number}` : ''
  }`;
}

/** The vulnerabilities worth a look that are within the policy's limits. */
export function allowedVulnerabilities(evaluation: EvaluationRecord) {
  const within = (rule: string) =>
    evaluation.rules.some((item) => item.rule_id === rule && item.passed);
  const { CRITICAL, HIGH, UNKNOWN } = evaluation.counts;
  return [
    { severity: 'critical', count: within('max_critical') ? CRITICAL : 0 },
    { severity: 'high', count: within('max_high') ? HIGH : 0 },
    {
      severity: 'unknown-severity',
      count: within('unknown_severity_action') ? UNKNOWN : 0,
    },
  ].filter(({ count }) => count > 0);
}
/** Such as "its 2 critical and 1 high vulnerabilities". */
export function countAllowed(evaluation: EvaluationRecord) {
  const allowed = allowedVulnerabilities(evaluation);
  if (allowed.length === 0) return undefined;
  const total = allowed.reduce((sum, { count }) => sum + count, 0);
  const found = joinWords(
    allowed.map(({ severity, count }) => `${formatNumber(count)} ${severity}`),
  );
  return `its ${found} ${total === 1 ? 'vulnerability' : 'vulnerabilities'}`;
}
/** Limits can allow a lot, so the result alone doesn't tell. */
export function describeAllowed(evaluation: EvaluationRecord) {
  const allowed = countAllowed(evaluation);
  if (!allowed) return undefined;
  const start = hasNewerVersion(evaluation)
    ? `Version ${evaluation.version_number} allowed`
    : evaluation.outcome === 'passed'
      ? 'That still allows'
      : 'This policy still allows';
  return `${start} ${allowed}.`;
}

const capitalized = (text: string) => text[0].toUpperCase() + text.slice(1);
/** Why a policy isn't met, built from the rules that failed. */
export function describeFailure(evaluation: EvaluationRecord) {
  const policy = hasNewerVersion(evaluation)
    ? `version ${evaluation.version_number}`
    : 'this policy';
  const failed = new Set(
    evaluation.rules.filter((rule) => !rule.passed).map((rule) => rule.rule_id),
  );
  const over: string[] = [];
  if (failed.has('max_critical')) over.push('critical');
  if (failed.has('max_high')) over.push('high');
  if (failed.has('unknown_severity_action')) over.push('unknown');
  const missingList = failed.has('require_sbom');
  const reasons: string[] = [];
  if (over.length > 0) {
    const words =
      joinWords(over) + (over.at(-1) === 'unknown' ? '-severity' : '');
    reasons.push(`It has more ${words} vulnerabilities than ${policy} allows.`);
  }
  if (missingList)
    reasons.push(
      `${capitalized(policy)} requires a software list, and it couldn’t be made for this scan.`,
    );
  return { reasons, onlyMissingList: missingList && over.length === 0 };
}

/** The result in a few words. Every outcome is named; none is assumed. */
export function describeOutcome(evaluation: EvaluationRecord, past: boolean) {
  const name = `“${evaluation.policy_name}”`;
  switch (evaluation.outcome) {
    case 'passed':
      return `${past ? 'Met' : 'Meets'} ${name}`;
    case 'failed':
      return `${past ? 'Didn’t' : 'Doesn’t'} meet ${name}`;
    case 'error':
      return `No answer for ${name}`;
    case 'nothing_to_check':
      return `Nothing to check for ${name}`;
  }
}

/** The same after a colon, with the version if that isn't the newest one. */
export function describeSaved(evaluation: EvaluationRecord, past: boolean) {
  const text = describeOutcome(evaluation, past).replace(
    `“${evaluation.policy_name}”`,
    () => policyLabel(evaluation),
  );
  return text[0].toLowerCase() + text.slice(1);
}

/** Why a check gave no result. */
export function describeProblem(failure: CheckFailure) {
  return failure === 'unknown'
    ? 'Lost contact, so we don’t know whether the check finished. Try again: if it did, you’ll see that result.'
    : 'The check didn’t finish, so there is no result. Try again.';
}
/** The same once something else is chosen in the menu. */
export function describeLateProblem({ failure, name, choose }: LateFailure) {
  return failure === 'unknown'
    ? `Lost contact, so we don’t know whether the check of ${name} finished. To find out, choose that ${choose} and check it again.`
    : `The check of ${name} didn’t finish, so there is no result. To try again, choose that ${choose} and check it.`;
}

/** The scanner is known to have recognised no packages. */
export function hasNothingToCheck(scan: ScanDetails) {
  return scan.package_count === 0 && !scan.vulnerabilities?.total;
}
/** No findings, and no record of whether anything was recognised. */
export function isUnverifiable(scan: ScanDetails) {
  return scan.package_count === null && !scan.vulnerabilities?.total;
}
/**
 * Version 1 let an image pass when nothing in it had been recognised, or when
 * nobody recorded whether anything was.
 */
export function isOlderRulesPass(
  evaluation: EvaluationRecord,
  scan: ScanDetails,
) {
  return (
    evaluation.outcome === 'passed' &&
    evaluation.evaluator_version === 1 &&
    (scan.package_count === 0 || isUnverifiable(scan))
  );
}

const DAY_MS = 86_400_000;
/** The scan's age, not the check's: a check doesn't look for anything new. */
export function scanAgeInDays(scan: ScanDetails, now: number) {
  return Math.floor(
    (now - Date.parse(scan.completed_at ?? scan.created_at)) / DAY_MS,
  );
}
/** After 30 days, a scan can't give a current answer. */
export function isOldScan(scan: ScanDetails, now: number) {
  return scanAgeInDays(scan, now) > 30;
}
/** Such as "based on a 37-day-old scan". */
export function describeScanAge(scan: ScanDetails, now: number) {
  const days = String(scanAgeInDays(scan, now));
  return `based on ${days.startsWith('8') ? 'an' : 'a'} ${days}-day-old scan`;
}
/**
 * Every check uses the same saved scan data. If one of them couldn't verify it,
 * the results of the others can't be relied on.
 */
export function hasNoAnswer(evaluations: EvaluationRecord[]) {
  return evaluations.some((item) => item.current && item.outcome === 'error');
}
/**
 * Whether a result is about the present: "Meets", not "Met". The page shows a
 * pass in green only if this is true. A fail stays one however old the scan is.
 */
export function stillCounts(
  evaluation: EvaluationRecord,
  scan: ScanDetails,
  now: number,
  /** All saved checks of the scan. */
  evaluations: EvaluationRecord[],
) {
  return (
    evaluation.current &&
    !hasNewerVersion(evaluation) &&
    !hasNothingToCheck(scan) &&
    !isUnverifiable(scan) &&
    !isOlderRulesPass(evaluation, scan) &&
    !(
      evaluation.outcome === 'passed' &&
      (isOldScan(scan, now) || hasNoAnswer(evaluations))
    )
  );
}
