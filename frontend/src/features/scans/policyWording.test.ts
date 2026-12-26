import { describe, expect, it } from 'vitest';
import { completedScan, counts, evaluation } from '../../../tests/fixtures';
import { otherPolicyId, rules } from '../../../tests/policyFixtures';
import {
  describeAllowed,
  describeFailure,
  describeOutcome,
  describeRules,
  describeSaved,
  describeScanAge,
} from './policyWording';

describe('policy wording', () => {
  it.each([
    [
      {},
      'Allows no critical, up to 5 high and no unknown severity. Requires a software list.',
    ],
    [
      { max_high: 0 },
      'Allows no critical, no high and no unknown severity. Requires a software list.',
    ],
    [
      {
        max_critical: 5000,
        max_high: 5000,
        require_sbom: false,
        unknown_severity_action: 'ignore' as const,
      },
      'Allows up to 5,000 critical and 5,000 high.',
    ],
    [
      { max_critical: 2, max_high: 0, require_sbom: false },
      'Allows up to 2 critical, no high and no unknown severity.',
    ],
  ])('sums up the rules: %j', (changes, expected) => {
    expect(describeRules({ ...rules, ...changes })).toBe(expected);
  });

  const more = (words: string) =>
    `It has more ${words} vulnerabilities than this policy allows.`;
  const missingList =
    'This policy requires a software list, and it couldn’t be made for this scan.';
  it.each([
    [counts(1), true, [more('critical')]],
    [counts(0, 9), true, [more('high')]],
    [counts(0, 0, 0, 0, 1), true, [more('unknown-severity')]],
    [counts(1, 9), true, [more('critical and high')]],
    [counts(1, 0, 0, 0, 1), true, [more('critical and unknown-severity')]],
    [counts(0, 9, 0, 0, 1), true, [more('high and unknown-severity')]],
    [
      counts(1, 9, 0, 0, 1),
      true,
      [more('critical, high and unknown-severity')],
    ],
    [counts(), false, [missingList]],
    [counts(1), false, [more('critical'), missingList]],
  ])('names only the rules that failed: %j', (found, hasSbom, reasons) => {
    const failure = describeFailure(evaluation({ counts: found, hasSbom }));
    expect(failure.reasons).toEqual(reasons);
    expect(failure.onlyMissingList).toBe(
      reasons.length === 1 && reasons[0] === missingList,
    );
  });

  it('names the version of a policy that has changed since', () => {
    const older = { latest_policy_version_id: otherPolicyId };
    expect(
      describeFailure(
        evaluation({ ...older, counts: counts(1, 9), hasSbom: false }),
      ).reasons,
    ).toEqual([
      'It has more critical and high vulnerabilities than version 1 allows.',
      'Version 1 requires a software list, and it couldn’t be made for this scan.',
    ]);
    expect(describeSaved(evaluation(older), true)).toBe(
      'met “Release gate” version 1',
    );
    expect(describeSaved(evaluation(), false)).toBe('meets “Release gate”');
  });

  const generous = {
    ...rules,
    max_critical: 5000,
    max_high: 5000,
    unknown_severity_action: 'ignore' as const,
  };
  const older = { latest_policy_version_id: otherPolicyId };
  it.each([
    ['That still allows', {}, true],
    ['This policy still allows', {}, false],
    ['Version 1 allowed', older, true],
    ['Version 1 allowed', older, false],
  ])('starts with “%s” for %j, list saved: %s', (start, changes, hasSbom) => {
    const allowed = (critical: number, high: number, unknown = 0) =>
      describeAllowed(
        evaluation({
          rule_snapshot: generous,
          counts: counts(critical, high, 9, 9, unknown),
          hasSbom,
          ...changes,
        }),
      );
    expect(allowed(1031, 82)).toBe(
      `${start} its 1,031 critical and 82 high vulnerabilities.`,
    );
    expect(allowed(1, 0)).toBe(`${start} its 1 critical vulnerability.`);
    expect(allowed(0, 1)).toBe(`${start} its 1 high vulnerability.`);
    expect(allowed(1, 1)).toBe(
      `${start} its 1 critical and 1 high vulnerabilities.`,
    );
    expect(allowed(0, 23)).toBe(`${start} its 23 high vulnerabilities.`);
    expect(allowed(1, 11, 10)).toBe(
      `${start} its 1 critical, 11 high and 10 unknown-severity vulnerabilities.`,
    );
    expect(allowed(0, 0, 41)).toBe(
      `${start} its 41 unknown-severity vulnerabilities.`,
    );
    expect(allowed(0, 0, 1)).toBe(
      `${start} its 1 unknown-severity vulnerability.`,
    );
    expect(allowed(0, 0)).toBeUndefined();
  });
  it('counts only the severities whose limit was met', () => {
    expect(describeAllowed(evaluation({ counts: counts(2, 3) }))).toBe(
      'This policy still allows its 3 high vulnerabilities.',
    );
    expect(
      describeAllowed(evaluation({ counts: counts(2, 9) })),
    ).toBeUndefined();
    // Unknown ones aren't allowed unless the policy ignores them.
    expect(describeAllowed(evaluation({ counts: counts(0, 3, 0, 0, 7) }))).toBe(
      'This policy still allows its 3 high vulnerabilities.',
    );
    // Nothing is known about the limits without an answer.
    expect(
      describeAllowed(evaluation({ counts: counts(0, 3), outcome: 'error' })),
    ).toBeUndefined();
  });

  it.each([
    [31, 'based on a 31-day-old scan'],
    [80, 'based on an 80-day-old scan'],
    [180, 'based on a 180-day-old scan'],
  ])('says that a scan is %i days old', (days, text) => {
    const now = Date.parse(completedScan.completed_at!) + days * 86_400_000;
    expect(describeScanAge(completedScan, now)).toBe(text);
  });

  it.each([
    ['passed', 'Meets “Release gate”', 'Met “Release gate”'],
    ['failed', 'Doesn’t meet “Release gate”', 'Didn’t meet “Release gate”'],
    ['error', 'No answer for “Release gate”', 'No answer for “Release gate”'],
    [
      'nothing_to_check',
      'Nothing to check for “Release gate”',
      'Nothing to check for “Release gate”',
    ],
  ] as const)('names the outcome %s', (outcome, now, before) => {
    expect(describeOutcome(evaluation({ outcome }), false)).toBe(now);
    expect(describeOutcome(evaluation({ outcome }), true)).toBe(before);
  });
});
