import type { ScanDetails } from '../src/api/types';
import { completedScan, counts, evaluation } from './fixtures';
import { otherPolicyId } from './policyFixtures';

const DAY = 86_400_000;
const systems = {
  unsupported: { family: 'debian', version: '9.8', support_ended: true },
  supported: { family: 'debian', version: '13.0', support_ended: false },
  'not recorded': null,
};
/** The policy has a version 2 that this scan wasn't checked against. */
const changed = {
  latest_policy_version_id: otherPolicyId,
  latest_version_number: 2,
};
const scanOfAge = (
  days: number,
  now: number,
  operating_system: ScanDetails['operating_system'] = systems.supported,
): ScanDetails => ({
  ...completedScan,
  created_at: new Date(now - 400 * DAY).toISOString(),
  completed_at: new Date(now - days * DAY).toISOString(),
  operating_system,
});
/** Every combination that changes what the page says about a saved check. */
export const resultCases = (
  ['passed', 'failed', 'only the list missing', 'error'] as const
).flatMap((outcome) =>
  (['unsupported', 'supported', 'not recorded'] as const).flatMap((system) =>
    [0, 30, 31, 37].flatMap((days) =>
      [false, true].flatMap((older) =>
        (['nothing', 'critical and high', 'unknown', 'all'] as const).map(
          (allows) => ({
            outcome,
            system,
            days,
            older,
            allows,
          }),
        ),
      ),
    ),
  ),
);
/** The scan and its check. The check was made now, however old the scan is. */
export function resultCase(
  { outcome, system, days, older, allows }: (typeof resultCases)[number],
  now: number,
) {
  const severe = allows === 'critical and high' || allows === 'all';
  const ignoresUnknown = allows === 'unknown' || allows === 'all';
  // It fails on unknown ones, or on critical ones if those are ignored.
  const fails = outcome === 'failed';
  const unknown = ignoresUnknown ? 10 : fails ? 1 : 0;
  const critical = severe || (fails && ignoresUnknown) ? 2 : 0;
  return {
    scan: scanOfAge(days, now, systems[system]),
    saved: evaluation({
      created_at: new Date(now).toISOString(),
      rule_snapshot: {
        max_critical: severe && !(fails && ignoresUnknown) ? 5000 : 0,
        max_high: 5000,
        require_sbom: true,
        unknown_severity_action: ignoresUnknown ? 'ignore' : 'fail',
      },
      counts: counts(critical, severe ? 23 : 0, 4, 4, unknown),
      hasSbom: outcome !== 'only the list missing',
      ...(outcome === 'error' && { outcome }),
      ...(older && changed),
    }),
  };
}

/** The strictest policy fails this scan, and one without limits is met. */
const found = counts(2, 23, 4, 4, 10);
const strict = {
  max_critical: 0,
  max_high: 0,
  require_sbom: true,
  unknown_severity_action: 'fail' as const,
};
const relaxed = {
  max_critical: 5000,
  max_high: 5000,
  require_sbom: true,
  unknown_severity_action: 'ignore' as const,
};
type Result = 'passed' | 'failed' | 'list missing' | 'error';
type Version = 'newest' | 'older';
export type Check = `${Result}, ${Version}`;
/** Give every policy its own first letter: its ID is made from it. */
export function savedCheck(check: Check, name: string) {
  const [result, version] = check.split(', ') as [Result, Version];
  const id = `00000000-0000-4000-8000-${String(name.charCodeAt(0)).padStart(12, '0')}`;
  return evaluation({
    evaluation_id: id,
    policy_id: id,
    policy_name: name,
    counts: found,
    rule_snapshot: result === 'failed' ? strict : relaxed,
    hasSbom: result !== 'list missing',
    ...(result === 'error' && { outcome: result, rules: [] }),
    ...(version === 'older' && changed),
  });
}

/** The box's sentences about the policy that leads, on a recent scan. */
const leaderSentences: Record<Check, string[]> = {
  'failed, newest': [
    'It has more critical, high and unknown-severity vulnerabilities than this policy allows.',
  ],
  'list missing, newest': [
    'This policy requires a software list, and it couldn’t be made for this scan.',
    '**This policy still allows its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
  ],
  'failed, older': [
    'It has more critical, high and unknown-severity vulnerabilities than version 1 allows.',
    'This policy has changed since then, and version 2 hasn’t been checked.',
  ],
  'list missing, older': [
    'Version 1 requires a software list, and it couldn’t be made for this scan.',
    '**Version 1 allowed its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
    'This policy has changed since then, and version 2 hasn’t been checked.',
  ],
  'error, newest': [
    'The saved scan data couldn’t be verified, so this is neither a pass nor a fail.',
  ],
  'error, older': [
    'The saved scan data couldn’t be verified, so this is neither a pass nor a fail.',
    'This policy has changed since then, and version 2 hasn’t been checked.',
  ],
  'passed, older': [
    'It met version 1, but this policy has changed since then. **Version 1 allowed its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
  ],
  'passed, newest': [
    'It’s within every limit in this policy. **That still allows its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
  ],
};
/** The rest of the box, by the result that leads. */
interface Box {
  tone: string;
  heading: string;
  next: string;
  /** The label of the button, if there is one. */
  action?: string;
}
const scanForAnswer = {
  next: 'scan it again to get a current answer.',
  action: 'Scan again',
};
const scanForList = {
  next: 'scan it again to try to make the list.',
  action: 'Scan again',
};
/** For every box with a check that has no answer, whichever result leads. */
const scanForData = { next: 'scan it again.', action: 'Scan again' };
const failedBox = { tone: 'not-met', heading: 'Doesn’t meet “Release gate”' };
const failedBeforeBox = {
  tone: 'not-met',
  heading: 'Didn’t meet “Release gate” version 1',
};
const unansweredBox = {
  tone: 'problem',
  heading: 'No answer for “Release gate”',
  ...scanForData,
};
const passedBeforeBox = {
  tone: 'plain',
  heading: 'Not checked against the newest “Release gate”',
};
const leaderBoxes: Record<Check, Record<'recent' | 'old', Box>> = {
  'failed, newest': {
    recent: {
      ...failedBox,
      next: 'move to a newer version of alpine that meets your policy.',
      action: 'Scan a newer version',
    },
    old: { ...failedBox, ...scanForAnswer },
  },
  'list missing, newest': {
    recent: { ...failedBox, ...scanForList },
    old: { ...failedBox, ...scanForList },
  },
  'failed, older': {
    recent: {
      ...failedBeforeBox,
      next: 'check it against version 2.',
      action: 'Check version 2',
    },
    old: { ...failedBeforeBox, ...scanForAnswer },
  },
  'list missing, older': {
    recent: { ...failedBeforeBox, ...scanForList },
    old: { ...failedBeforeBox, ...scanForList },
  },
  'error, newest': { recent: unansweredBox, old: unansweredBox },
  'error, older': { recent: unansweredBox, old: unansweredBox },
  'passed, older': {
    recent: {
      ...passedBeforeBox,
      next: 'check it against version 2 to get a clear yes or no.',
      action: 'Check version 2',
    },
    old: { ...passedBeforeBox, ...scanForAnswer },
  },
  'passed, newest': {
    recent: {
      tone: 'met',
      heading: 'Meets “Release gate”',
      next: 'look through the critical, high and unknown-severity ones below, and decide whether you accept them.',
    },
    old: {
      tone: 'plain',
      heading: 'Met “Release gate”, based on a 37-day-old scan',
      ...scanForAnswer,
    },
  },
};
/** The sentence about a second policy, by the result of the first. */
type Leader = 'afterFailure' | 'afterNoAnswer' | 'afterPass';
type Sentences = Partial<Record<Leader, string>>;
const failed: Sentences = {
  afterFailure: 'It doesn’t meet “Other gate” either.',
};
const failedBefore: Sentences = {
  afterFailure:
    'It didn’t meet “Other gate” version 1 either, and that policy has changed since then.',
};
const unanswered: Sentences = {
  afterFailure:
    'There is no answer for “Other gate”. This result used the same saved data, so don’t rely on it either.',
  afterNoAnswer: 'There is no answer for “Other gate”.',
};
const unansweredBefore: Sentences = {
  afterFailure:
    'There is no answer for “Other gate” version 1. This result used the same saved data, so don’t rely on it either.',
  afterNoAnswer: 'There is no answer for “Other gate” version 1.',
};
const passedBefore: Sentences = {
  afterFailure:
    'It did meet “Other gate” version 1, but that policy has changed since then. **Version 1 allowed its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
  afterNoAnswer:
    'Another check said it meets “Other gate” version 1. It used the same saved data, so don’t rely on that either.',
  afterPass:
    'It also met “Other gate” version 1, but that policy has changed since then.',
};
const secondSentences: Record<Check, Record<'recent' | 'old', Sentences>> = {
  'failed, newest': { recent: failed, old: failed },
  'list missing, newest': { recent: failed, old: failed },
  'failed, older': { recent: failedBefore, old: failedBefore },
  'list missing, older': { recent: failedBefore, old: failedBefore },
  'error, newest': { recent: unanswered, old: unanswered },
  'error, older': { recent: unansweredBefore, old: unansweredBefore },
  'passed, older': { recent: passedBefore, old: passedBefore },
  'passed, newest': {
    recent: {
      afterFailure:
        'It does meet “Other gate”. **That still allows its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
      afterNoAnswer:
        'Another check said it meets “Other gate”. It used the same saved data, so don’t rely on that either.',
      afterPass: 'It also meets “Other gate”.',
    },
    old: {
      afterFailure:
        'It did meet “Other gate”. **That still allows its 2 critical, 23 high and 10 unknown-severity vulnerabilities.**',
      afterNoAnswer:
        'Another check said it meets “Other gate”. It used the same saved data, so don’t rely on that either.',
      afterPass: 'It also met “Other gate”.',
    },
  },
};
/** The order in which the API returns them. */
const ranks: Record<Check, number> = {
  'failed, newest': 0,
  'list missing, newest': 0,
  'failed, older': 1,
  'list missing, older': 1,
  'error, newest': 2,
  'error, older': 2,
  'passed, older': 3,
  'passed, newest': 4,
};
const checks = Object.keys(ranks) as Check[];
/** Two policies, and every sentence the box should have about them. */
export const policyPairs = (['recent', 'old'] as const).flatMap((age) =>
  checks.flatMap((leader) =>
    checks
      .filter((second) => ranks[leader] <= ranks[second])
      .map((second) => ({
        age,
        leader,
        second,
        box: {
          ...leaderBoxes[leader][age],
          ...(second.startsWith('error') && scanForData),
        },
        sentences: [
          ...leaderSentences[leader],
          secondSentences[second][age][
            leader.startsWith('passed')
              ? 'afterPass'
              : leader.startsWith('error')
                ? 'afterNoAnswer'
                : 'afterFailure'
          ],
          ...(age === 'old'
            ? [
                'This scan is 37 days old, so it doesn’t include vulnerabilities published since then.',
              ]
            : []),
        ],
      })),
  ),
);
export function policyPair(
  { age, leader, second }: (typeof policyPairs)[number],
  now: number,
) {
  return {
    scan: scanOfAge(age === 'old' ? 37 : 0, now),
    saved: [
      savedCheck(leader, 'Release gate'),
      savedCheck(second, 'Other gate'),
    ],
  };
}
