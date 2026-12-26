import { describe, expect, it } from 'vitest';
import {
  completedScan,
  counts,
  evaluation,
  failedScan,
  sampleScan,
  unfinishedScan,
  withFailure,
} from '../../../tests/fixtures';
import { otherPolicyId } from '../../../tests/policyFixtures';
import {
  policyPair,
  policyPairs,
  resultCase,
  resultCases,
  savedCheck,
} from '../../../tests/resultCases';
import type { ScanDetails } from '../../api/types';
import type { Check } from '../../../tests/resultCases';
import { failureAnswer, progressAnswer, resultAnswer } from './answer';
import type { Answer } from './answer';

const NOW = Date.parse(completedScan.completed_at!) + 60_000;
const DAY = 86_400_000;
const nginx: ScanDetails = {
  ...completedScan,
  image_reference: 'docker.io/library/nginx:1.14.2',
};
const unsupported: ScanDetails = {
  ...nginx,
  operating_system: { family: 'debian', version: '9.8', support_ended: true },
};
const empty: ScanDetails = {
  ...nginx,
  package_count: 0,
  vulnerabilities: { total: 0, with_fix: 0, counts: counts() },
};
const failed = evaluation({ counts: counts(1) });
const passed = evaluation();
const result = (
  scan: ScanDetails,
  evaluations = [passed],
  { hasPolicies = true, now = NOW } = {},
) => resultAnswer(scan, evaluations, hasPolicies, now);
/** What stands out is between two asterisks. */
const lines = (answer: Answer) =>
  answer.reasons.map((reason) =>
    typeof reason === 'string'
      ? reason
      : `${reason.text} **${reason.strong}**`.trim(),
  );
const WARNING =
  'Its operating system, Debian 9.8, no longer gets security updates, so there may be more than the scan found.';

describe('the answer for a finished scan', () => {
  it('says which policy is not met and points to a newer version', () => {
    expect(result(nginx, [failed])).toMatchObject({
      tone: 'not-met',
      heading: 'Doesn’t meet “Release gate”',
      next: 'move to a newer version of nginx that meets your policy.',
      action: {
        label: 'Scan a newer version',
        to: '/scans?image=docker.io%2Flibrary%2Fnginx%3A',
      },
    });
  });
  it('asks for another scan when only the software list is missing', () => {
    expect(result(nginx, [evaluation({ hasSbom: false })])).toMatchObject({
      tone: 'not-met',
      next: 'scan it again to try to make the list.',
      action: {
        label: 'Scan again',
        to: '/scans?image=docker.io%2Flibrary%2Fnginx%3A1.14.2',
      },
    });
  });
  it('says a met policy needs nothing right now', () => {
    const answer = result(nginx);
    expect(answer).toMatchObject({
      tone: 'met',
      heading: 'Meets “Release gate”',
      reasons: ['It’s within every limit in this policy.'],
    });
    expect(answer.next).toMatch(/^nothing right now/);
    expect(answer.action).toBeUndefined();
  });

  it.each([
    ['the policy is not met', [failed]],
    ['the policy is met', [passed]],
    ['nothing was checked', []],
    ['a check gave no answer', [evaluation({ outcome: 'error' })]],
  ])('warns about an unsupported operating system when %s', (_, saved) => {
    expect(result(unsupported, saved).warning).toBe(WARNING);
  });
  it('advises a move when the policy passes on an unsupported system', () => {
    expect(result(unsupported)).toMatchObject({
      next: 'plan a move to a newer version of nginx, even though this one passes.',
      action: { label: 'Scan a newer version' },
    });
  });
  it('warns without a name when the system has none', () => {
    const scan = {
      ...nginx,
      operating_system: { family: null, version: null, support_ended: true },
    };
    expect(result(scan).warning).toMatch(/^Its operating system no longer/);
  });
  it('does not claim support just because the scanner gave no warning', () => {
    const answer = result(nginx);
    expect(answer.warning).toBeUndefined();
    expect(JSON.stringify(answer)).not.toMatch(/support|operating system/i);
  });
  it('says so when the scan never recorded the operating system', () => {
    expect(result({ ...nginx, operating_system: null }).reasons.at(-1)).toMatch(
      /older scans didn’t record that/,
    );
  });

  it('leaves out checks that a newer version replaced', () => {
    const replaced = evaluation({ current: false });
    expect(result(nginx, [failed, replaced]).reasons).toHaveLength(1);
    expect(result(nginx, [replaced]).heading).toBe(
      'Not checked against a policy yet',
    );
  });

  it.each([[[failed]], [[passed]], [[]]])(
    'asks for a new scan after 30 days, whatever the result',
    (saved) => {
      const at = Date.parse(nginx.completed_at!);
      const recent = result(nginx, saved, { now: at + 30 * DAY });
      expect(recent.action?.label).not.toBe('Scan again');
      const old = result(nginx, saved, { now: at + 37 * DAY });
      expect(old.reasons).toContain(
        'This scan is 37 days old, so it doesn’t include vulnerabilities published since then.',
      );
      expect(old).toMatchObject({
        next: 'scan it again to get a current answer.',
        action: { label: 'Scan again' },
      });
    },
  );

  it('offers a check, or a first policy, when nothing was checked', () => {
    expect(result(nginx, [])).toMatchObject({
      tone: 'plain',
      heading: 'Not checked against a policy yet',
      reasons: [
        'Whether these vulnerabilities are acceptable depends on your limits.',
      ],
      pickPolicy: true,
    });
    const first = result(nginx, [], { hasPolicies: false });
    expect(first.reasons[0]).toMatch(/and you haven’t set any\.$/);
    expect(first.pickPolicy).toBeUndefined();
    expect(first.action).toEqual({ label: 'Create a policy', to: '/policies' });
  });
  it('does not offer a check the server would refuse', () => {
    expect(result({ ...nginx, digest: null }, [])).toMatchObject({
      action: { label: 'Scan again' },
    });
  });

  it('gives no pass or fail when a check could not verify the data', () => {
    const answer = result(nginx, [evaluation({ outcome: 'error' })]);
    expect(answer).toMatchObject({
      tone: 'problem',
      heading: 'No answer for “Release gate”',
      action: { label: 'Scan again' },
    });
    expect(answer.reasons[0]).toMatch(/neither a pass nor a fail/);
  });

  it.each([
    ['nothing was checked', []],
    ['nothing could be checked', [evaluation({ outcome: 'nothing_to_check' })]],
    ['it passed under the older rules', [evaluation({ evaluator_version: 1 })]],
    ['it is said to pass now', [passed]],
    ['it is said to fail', [failed]],
  ])('never reads as a pass without packages, when %s', (_, saved) => {
    const answer = result(empty, saved);
    expect(answer.heading).toBe('Nothing to check');
    expect(answer.tone).toBe('plain');
    expect(answer.icon).toBe('minus');
    expect(answer.action).toBeUndefined();
    expect(answer.pickPolicy).toBeUndefined();
    expect(JSON.stringify(answer)).not.toMatch(/meets|within every limit/i);
  });
  it('never reads as a pass for the outcome nothing_to_check', () => {
    const answer = result(nginx, [evaluation({ outcome: 'nothing_to_check' })]);
    expect(answer.heading).toBe('Nothing to check');
    expect(answer.tone).toBe('plain');
  });
  it.each([
    ['nothing was checked', []],
    ['it passed under the older rules', [evaluation({ evaluator_version: 1 })]],
    ['it is said to pass now', [passed]],
    ['a check gave no answer', [evaluation({ outcome: 'error' })]],
  ])('gives no answer when the package count is unknown and %s', (_, saved) => {
    const answer = result({ ...empty, package_count: null }, saved);
    expect(answer).toMatchObject({
      tone: 'plain',
      heading: 'Not enough saved to give an answer',
      action: { label: 'Scan again' },
    });
    expect(answer.pickPolicy).toBeUndefined();
  });
  it('does not trust an older pass when findings contradict the package count', () => {
    expect(
      result({ ...nginx, package_count: 0 }, [
        evaluation({ evaluator_version: 1 }),
      ]).heading,
    ).toBe('Not checked against a policy yet');
  });
  it('still uses an older pass for a scan that recognised packages', () => {
    expect(result(nginx, [evaluation({ evaluator_version: 1 })]).tone).toBe(
      'met',
    );
  });
  it('presents a sample as a sample', () => {
    expect(result(sampleScan)).toMatchObject({
      tone: 'plain',
      heading: 'This is a sample, not a real scan',
      action: { label: 'Scan an image', to: '/scans' },
    });
  });
});

describe('a result with everything that applies to it', () => {
  it.each(resultCases)(
    '$outcome, system $system, $days days old, older version: $older, allows some: $allows',
    (options) => {
      const { outcome, system, days, older, allows } = options;
      const { scan, saved } = resultCase(options, NOW);
      const listMissing = outcome === 'only the list missing';
      const answer = result(
        { ...scan, image_reference: nginx.image_reference },
        [saved],
      );
      const passed = outcome === 'passed';
      const error = outcome === 'error';
      const old = days > 30;
      const allowed = allows !== 'nothing' && !error;
      const failed = outcome === 'failed';

      // Every line, and nothing else.
      const found = {
        nothing: '',
        'critical and high': '2 critical and 23 high',
        unknown: '10 unknown-severity',
        // Without its critical ones, if those are why it fails.
        all: failed
          ? '23 high and 10 unknown-severity'
          : '2 critical, 23 high and 10 unknown-severity',
      }[allows];
      const its = `its ${found} vulnerabilities.**`;
      const ageLine = `This scan is ${days} days old, so it doesn’t include vulnerabilities published since then.`;
      const expected: string[] = [];
      if (passed && older)
        expected.push(
          'It met version 1, but this policy has changed since then.' +
            (allowed ? ` **Version 1 allowed ${its}` : ''),
        );
      else if (passed && allowed)
        expected.push(
          `It’s within every limit in this policy. **That still allows ${its}`,
        );
      else if (passed && !old)
        expected.push('It’s within every limit in this policy.');
      if (error)
        expected.push(
          'The saved scan data couldn’t be verified, so this is neither a pass nor a fail.',
        );
      if (failed)
        expected.push(
          `It has more ${allows === 'unknown' || allows === 'all' ? 'critical' : 'unknown-severity'} vulnerabilities than ${older ? 'version 1' : 'this policy'} allows.`,
        );
      if (listMissing)
        expected.push(
          `${older ? 'Version 1' : 'This policy'} requires a software list, and it couldn’t be made for this scan.`,
        );
      if (!passed && allowed)
        expected.push(
          `**${older ? 'Version 1 allowed' : 'This policy still allows'} ${its}`,
        );
      if (!passed && older)
        expected.push(
          'This policy has changed since then, and version 2 hasn’t been checked.',
        );
      if (old) expected.push(ageLine);
      if (system === 'not recorded')
        expected.push(
          'It doesn’t say whether the operating system still gets security updates, because older scans didn’t record that.',
        );
      expect(lines(answer)).toEqual(expected);
      expect(answer.warning).toBe(
        system === 'unsupported' ? WARNING : undefined,
      );

      const heading = passed
        ? older
          ? 'Not checked against the newest “Release gate”'
          : old
            ? `Met “Release gate”, based on a ${days}-day-old scan`
            : 'Meets “Release gate”'
        : error
          ? 'No answer for “Release gate”'
          : older
            ? 'Didn’t meet “Release gate” version 1'
            : 'Doesn’t meet “Release gate”';
      expect(answer.heading).toBe(heading);
      const green = passed && !older && !old;
      expect(answer.tone === 'met').toBe(green);
      expect(answer.icon === 'check').toBe(green);

      // The first step that applies, and only that one.
      const steps: [boolean, string, string?][] = [
        [error, 'scan it again.', 'Scan again'],
        [listMissing, 'scan it again to try to make the list.', 'Scan again'],
        [
          old && system === 'unsupported',
          'move to a newer version of nginx, because scanning this one again won’t bring back its updates.',
          'Scan a newer version',
        ],
        [old, 'scan it again to get a current answer.', 'Scan again'],
        [
          older && passed,
          'check it against version 2 to get a clear yes or no.',
          'Check version 2',
        ],
        [older, 'check it against version 2.', 'Check version 2'],
        [
          !passed,
          'move to a newer version of nginx that meets your policy.',
          'Scan a newer version',
        ],
        [
          system === 'unsupported',
          'plan a move to a newer version of nginx, even though this one passes.',
          'Scan a newer version',
        ],
        [
          allowed,
          `look through the ${
            {
              nothing: '',
              'critical and high': 'critical and high',
              unknown: 'unknown-severity',
              all: 'critical, high and unknown-severity',
            }[allows]
          } ones below, and decide whether you accept them.`,
        ],
        [
          true,
          'nothing right now. Scan it again from time to time, because new vulnerabilities are published every day.',
        ],
      ];
      const [, next, label] = steps.find(([applies]) => applies)!;
      expect(answer.next).toBe(next);
      expect(answer.action?.label).toBe(label);
      expect(answer.pickPolicy).toBeUndefined();
      if (label === 'Check version 2')
        expect(answer.action).toHaveProperty('versionId', otherPolicyId);
    },
  );
  it('asks to look through one vulnerability', () => {
    expect(result(nginx, [evaluation({ counts: counts(0, 1) })]).next).toBe(
      'look through the high one below, and decide whether you accept it.',
    );
    const unknown = evaluation({
      counts: counts(0, 0, 3, 0, 1),
      rule_snapshot: {
        ...passed.rule_snapshot,
        unknown_severity_action: 'ignore',
      },
    });
    expect(result(nginx, [unknown]).next).toBe(
      'look through the unknown-severity one below, and decide whether you accept it.',
    );
  });
  const FAILED =
    'It has more critical, high and unknown-severity vulnerabilities than this policy allows.';
  const UNVERIFIED =
    'The saved scan data couldn’t be verified, so this is neither a pass nor a fail.';
  const ITS = 'its 2 critical, 23 high and 10 unknown-severity vulnerabilities';
  it.each<[string, [string, Check][], string[]]>([
    [
      'no answer, a pass and a failure',
      [
        ['X', 'error, newest'],
        ['A', 'passed, newest'],
        ['C', 'failed, newest'],
      ],
      [
        UNVERIFIED,
        'Other checks said it meets “A”, and doesn’t meet “C”. They used the same saved data, so don’t rely on them either.',
      ],
    ],
    [
      'no answer and two passes, one of an older version',
      [
        ['X', 'error, newest'],
        ['A', 'passed, older'],
        ['B', 'passed, newest'],
      ],
      [
        UNVERIFIED,
        'Other checks said it meets “A” version 1 and “B”. They used the same saved data, so don’t rely on them either.',
      ],
    ],
    [
      'a failure, no answer and a pass',
      [
        ['F', 'failed, newest'],
        ['X', 'error, newest'],
        ['A', 'passed, newest'],
      ],
      [
        FAILED,
        'There is no answer for “X”. This result used the same saved data, so don’t rely on it either.',
        'Another check said it meets “A”. It used the same saved data, so don’t rely on that either.',
      ],
    ],
    [
      'a failure, no answer and another failure',
      [
        ['F', 'failed, newest'],
        ['C', 'failed, older'],
        ['X', 'error, newest'],
      ],
      [
        FAILED,
        'There is no answer for “X”. This result used the same saved data, so don’t rely on it either.',
        'Another check said it doesn’t meet “C” version 1. It used the same saved data, so don’t rely on that either.',
      ],
    ],
    [
      'a failure, no answer, two passes and another failure',
      [
        ['F', 'failed, newest'],
        ['C', 'failed, newest'],
        ['X', 'error, newest'],
        ['A', 'passed, newest'],
        ['B', 'passed, newest'],
      ],
      [
        FAILED,
        'There is no answer for “X”. This result used the same saved data, so don’t rely on it either.',
        'Other checks said it meets “A” and “B”, and doesn’t meet “C”. They used the same saved data, so don’t rely on them either.',
      ],
    ],
    [
      'no answer twice, and two failures',
      [
        ['X', 'error, newest'],
        ['Y', 'error, newest'],
        ['C', 'failed, newest'],
        ['D', 'failed, newest'],
      ],
      [
        UNVERIFIED,
        'There is no answer for “Y”.',
        'Other checks said it doesn’t meet “C” and “D”. They used the same saved data, so don’t rely on them either.',
      ],
    ],
    [
      'a failure and two passes that allow the same',
      [
        ['F', 'failed, newest'],
        ['A', 'passed, newest'],
        ['B', 'passed, newest'],
      ],
      [FAILED, `It does meet “A” and “B”. **Those still allow ${ITS}.**`],
    ],
    [
      'two failures and two passes, of older versions',
      [
        ['F', 'failed, newest'],
        ['C', 'failed, older'],
        ['D', 'failed, older'],
        ['A', 'passed, older'],
        ['B', 'passed, older'],
      ],
      [
        FAILED,
        'It didn’t meet “C” version 1 and “D” version 1 either, and those policies have changed since then.',
        `It did meet “A” version 1 and “B” version 1, but those policies have changed since then. **Those versions allowed ${ITS}.**`,
      ],
    ],
    [
      'a failure and passes of an older and a newest version',
      [
        ['F', 'failed, newest'],
        ['A', 'passed, older'],
        ['B', 'passed, newest'],
      ],
      [
        FAILED,
        `It does meet “B”. **That still allows ${ITS}.**`,
        `It did meet “A” version 1, but that policy has changed since then. **Version 1 allowed ${ITS}.**`,
      ],
    ],
  ])('says everything about %s', (_, checks, sentences) => {
    const saved = checks.map(([name, check]) => savedCheck(check, name));
    expect(lines(result(nginx, saved))).toEqual(sentences);
  });
  it.each([
    ['failed, newest', 'recent', nginx, NOW],
    ['failed, older', 'recent', nginx, NOW],
    ['failed, newest', 'unsupported', unsupported, NOW],
    ['failed, older', 'unsupported', unsupported, NOW],
    ['failed, newest', 'old and unsupported', unsupported, NOW + 37 * DAY],
    ['list missing, newest', 'recent', nginx, NOW],
  ] as const)(
    'asks for a new scan after “%s”, no answer and a pass on a scan that is %s',
    (check, _, scan, now) => {
      const saved = [
        savedCheck(check, 'F'),
        savedCheck('error, newest', 'X'),
        savedCheck('passed, newest', 'A'),
      ];
      const answer = result(scan, saved, { now });
      expect(answer).toMatchObject({
        tone: 'not-met',
        icon: 'cross',
        heading:
          check === 'failed, older'
            ? 'Didn’t meet “F” version 1'
            : 'Doesn’t meet “F”',
        next: 'scan it again.',
        action: {
          label: 'Scan again',
          to: '/scans?image=docker.io%2Flibrary%2Fnginx%3A1.14.2',
        },
      });
      expect(answer.warning).toBe(scan === unsupported ? WARNING : undefined);
    },
  );
  it('keeps what each of the other policies allows apart', () => {
    const passes = [counts(0, 3), counts(0, 3, 0, 0, 1), counts()].map(
      (found, index) => ({
        ...savedCheck('passed, newest', 'ABC'[index]),
        counts: found,
      }),
    );
    expect(lines(result(nginx, [failed, ...passes])).slice(1)).toEqual([
      'It does meet “A”. **That still allows its 3 high vulnerabilities.**',
      'It does meet “B”. **That still allows its 3 high and 1 unknown-severity vulnerabilities.**',
      'It does meet “C”.',
    ]);
  });
  it('never lets a pass lead when another check has no answer', () => {
    const answer = result(nginx, [passed, savedCheck('error, newest', 'X')]);
    expect(answer.heading).toBe('No answer for “X”');
    expect(answer.tone).toBe('problem');
  });
  it('forgets a missing answer once that policy has a new result', () => {
    const replaced = {
      ...savedCheck('error, newest', 'X'),
      current: false,
    };
    expect(result(nginx, [passed, replaced]).tone).toBe('met');
  });
  it('advises a move for an old, unsupported scan without a check too', () => {
    const answer = result(unsupported, [], { now: NOW + 37 * DAY });
    expect(answer.action?.label).toBe('Scan a newer version');
  });
  it.each(policyPairs)(
    'leads with $leader, then mentions $second, on a scan that is $age',
    (pair) => {
      const { scan, saved } = policyPair(pair, NOW);
      const answer = result(scan, saved);
      expect(lines(answer)).toEqual(pair.sentences);
      const { tone, heading, next, action } = answer;
      expect({ tone, heading, next, action: action?.label }).toEqual({
        action: undefined,
        ...pair.box,
      });
    },
  );
  it('keeps the warning when there was nothing to check', () => {
    const scan = { ...empty, operating_system: unsupported.operating_system };
    expect(result(scan).warning).toBe(WARNING);
  });
});

describe('the answer while a scan is not finished', () => {
  const started = Date.parse(unfinishedScan.started_at!);
  const queued: ScanDetails = {
    ...unfinishedScan,
    status: 'queued',
    started_at: null,
  };
  it('waits, then counts the time spent scanning', () => {
    expect(progressAnswer(queued, NOW, false).heading).toBe('Waiting to start');
    expect(
      progressAnswer(unfinishedScan, started + 12_000, false).heading,
    ).toBe('Scanning, 12 seconds so far');
  });
  it('does not read the running time out', () => {
    expect(
      progressAnswer(unfinishedScan, started + 12_000, false).announcement,
    ).toBe('Scanning');
  });
  it.each([
    ['registry_unavailable', /^Docker Hub didn’t answer in time\./],
    ['registry_rate_limited', /^Docker Hub is limiting requests\./],
    ['scanner_timeout', /^The scan took too long\./],
    ['something_new', /^ContainerGuard tries up to 3 times/],
  ])('explains a new attempt after %s', (failure_code, reason) => {
    const answer = progressAnswer(
      withFailure(queued, failure_code),
      NOW,
      false,
    );
    expect(answer.heading).toBe('Trying again in a few seconds');
    expect(answer.reasons[0]).toMatch(reason);
    expect(answer.reasons[0]).toMatch(/tries up to 3 times/);
  });
  it('mentions a new attempt only while the scan is queued', () => {
    const running = withFailure(unfinishedScan, 'scanner_timeout');
    expect(progressAnswer(running, started + 1_000, false).heading).not.toMatch(
      /again/,
    );
  });
  it('calls a scan stuck after 30 minutes, not before', () => {
    const almost = started + 30 * 60_000 - 1;
    expect(progressAnswer(unfinishedScan, almost, false).heading).toBe(
      'Scanning, 29 minutes so far',
    );
    expect(progressAnswer(unfinishedScan, almost + 1, false)).toMatchObject({
      heading: 'Still scanning after 30 minutes',
      next: 'follow “Recover an interrupted scan” in the README.',
    });
  });
  it('says so when a scan still waits after 30 minutes, not before', () => {
    const created = Date.parse(queued.created_at);
    const almost = created + 30 * 60_000 - 1;
    expect(progressAnswer(queued, almost, false).heading).toBe(
      'Waiting to start',
    );
    expect(progressAnswer(queued, created + 45 * 60_000, false)).toMatchObject({
      tone: 'problem',
      heading: 'Still waiting after 45 minutes',
      reasons: [
        'Other scans may be ahead of it, or the part of ContainerGuard that runs scans may have stopped.',
      ],
      next: 'look at your scans. If none is running, follow “Recover an interrupted scan” in the README.',
      action: { label: 'Back to scans', to: '/scans' },
    });
    const retrying = withFailure(queued, 'scanner_timeout');
    expect(progressAnswer(retrying, almost + 1, false).heading).toBe(
      'Still waiting after 30 minutes',
    );
    expect(progressAnswer(queued, almost + 1, true).heading).toBe(
      'Waiting to start',
    );
  });
  it('claims nothing about the scan after losing contact', () => {
    const answer = progressAnswer(unfinishedScan, started + 9e6, true);
    expect(answer.heading).toBe('Scanning');
    expect(answer.reasons).toEqual([
      'The scan may still be running. This page will update when it reconnects.',
    ]);
  });
});

describe('the answer for a failed scan', () => {
  const same = '/scans?image=docker.io%2Flibrary%2Falpine%3A3.20.0';
  const repository = '/scans?image=docker.io%2Flibrary%2Falpine%3A';
  it.each([
    ['image_not_found', 'image not found', 'Correct the name', same],
    [
      'registry_rate_limited',
      'Docker Hub is limiting requests',
      'Scan again',
      same,
    ],
    ['registry_unavailable', 'couldn’t reach Docker Hub', 'Scan again', same],
    [
      'image_unsupported',
      'no version ContainerGuard can read',
      'Change the tag',
      repository,
    ],
    ['scanner_timeout', 'it took too long', 'Scan again', same],
    ['scanner_unavailable', 'the scanner didn’t start', 'Scan again', same],
    ['output_limit', 'the result was too big', 'Change the tag', repository],
    ['scanner_failed', 'the scanner had a problem', 'Scan again', same],
    ['invalid_report', 'the scanner had a problem', 'Scan again', same],
    ['persistence_failed', 'the result couldn’t be saved', 'Scan again', same],
    ['resolution_failed', 'couldn’t get the image', 'Scan again', same],
    ['enqueue_failed', 'it couldn’t be queued', 'Scan again', same],
  ])('explains %s', (failure_code, problem, label, to) => {
    expect(failureAnswer(withFailure(failedScan, failure_code))).toMatchObject({
      tone: 'problem',
      heading: `Scan failed: ${problem}`,
      action: { label, to },
    });
  });
  it.each([null, 'something_new'])('stays neutral for %s', (failure_code) => {
    expect(failureAnswer(withFailure(failedScan, failure_code))).toMatchObject({
      heading: 'Scan failed',
      action: { label: 'Scan again', to: same },
    });
  });
});
