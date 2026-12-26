import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { completedScan, evaluation } from '../../../tests/fixtures';
import { policy, version } from '../../../tests/policyFixtures';
import {
  resultCase,
  resultCases,
  savedCheck,
} from '../../../tests/resultCases';
import type { EvaluationRecord, ScanDetails } from '../../api/types';
import { resultAnswer } from './answer';
import { ChecksPanel } from './ChecksPanel';
import type { PolicyCheck } from './usePolicyCheck';

const NOW = Date.parse(completedScan.completed_at!) + 60_000;
/** The tab with one saved check, and its version selected in the menu. */
function show(
  scan: ScanDetails,
  saved: EvaluationRecord,
  others: EvaluationRecord[] = [],
) {
  const check: PolicyCheck = {
    policies: [policy],
    loading: false,
    notLoaded: false,
    retry: () => {},
    policy,
    versions: [version],
    version,
    alreadySaved: saved,
    choosePolicy: () => {},
    chooseVersion: () => {},
    check: async () => {},
    checking: null,
    isChecking: () => false,
    failed: null,
    failure: () => null,
    lateFailure: () => null,
  };
  render(
    <ChecksPanel
      scan={scan}
      now={NOW}
      evaluations={[saved, ...others]}
      notLoaded={false}
      onRetry={() => {}}
      check={check}
      claimFocus={() => false}
    />,
  );
  const [title] = screen.getAllByRole('heading');
  const already = screen.getByText(/^Already checked/).parentElement!;
  return {
    texts: [title.textContent, already.textContent],
    icons: [title, already].map(
      (element) => element.querySelector('.icon')!.classList,
    ),
  };
}

describe('a saved check in the tab', () => {
  it.each(resultCases)(
    '$outcome, system $system, $days days old, older version: $older, allows some: $allows',
    (options) => {
      const { outcome, days, older } = options;
      const { scan, saved } = resultCase(options, NOW);
      const { texts, icons } = show(scan, saved);
      const passed = outcome === 'passed';
      const words = passed
        ? older || days > 30
          ? 'Met'
          : 'Meets'
        : outcome === 'error'
          ? 'No answer for'
          : older
            ? 'Didn’t meet'
            : 'Doesn’t meet';
      expect(texts).toEqual([
        `${words} “Release gate”${older ? ' A newer version exists' : ''}`,
        `Already checked: ${words[0].toLowerCase()}${words.slice(1)} “Release gate”${older ? ' version 1' : ''}.`,
      ]);
      const green = passed && !older && days <= 30;
      const tone = green ? 'tone-met' : passed ? 'tone-plain' : 'tone-not-met';
      for (const icon of icons) expect([...icon]).toContain(tone);
      // On an old scan, a rule that was met isn't green in a failed check either.
      const counts = !older && days <= 30;
      for (const row of screen.queryAllByText('Met'))
        expect(row).toHaveClass(counts ? 'tone-met' : 'tone-plain');
      for (const row of screen.queryAllByText('Not met'))
        expect(row).toHaveClass('tone-not-met');
      const age = screen
        .getByText(/^Version 1, checked/)
        .textContent.split(', based on ')[1];
      expect(age).toBe(days > 30 ? `a ${days}-day-old scan` : undefined);
      // The box says the same.
      expect(resultAnswer(scan, [saved], true, NOW).tone === 'met').toBe(green);
    },
  );
  it.each([
    ['a newer check replaced it', completedScan, { current: false }],
    [
      'no packages were recognised',
      {
        ...completedScan,
        package_count: 0,
        vulnerabilities: { ...completedScan.vulnerabilities!, total: 0 },
      },
      {},
    ],
    [
      'it was made under older rules',
      { ...completedScan, package_count: 0 },
      { evaluator_version: 1 },
    ],
  ])('shows a pass in grey and in the past when %s', (_, scan, changes) => {
    const { texts, icons } = show(scan, evaluation(changes));
    expect(texts[0]).toMatch(/^Met “Release gate”/);
    expect(texts[1]).toBe('Already checked: met “Release gate”.');
    for (const icon of icons) expect([...icon]).toContain('tone-plain');
  });
  it('has no green pass when another check has no answer', () => {
    const { texts, icons } = show(completedScan, evaluation(), [
      savedCheck('error, newest', 'Other gate'),
      savedCheck('failed, newest', 'Strict gate'),
      savedCheck('passed, newest', 'Relaxed gate'),
    ]);
    expect(texts).toEqual([
      'Met “Release gate”',
      'Already checked: met “Release gate”.',
    ]);
    for (const icon of icons) expect([...icon]).toContain('tone-plain');
    expect(
      screen.getAllByRole('heading').map((heading) => heading.textContent),
    ).toEqual([
      'Met “Release gate”',
      'No answer for “Other gate”',
      'Doesn’t meet “Strict gate”',
      'Met “Relaxed gate”',
    ]);
    const passes = screen
      .getAllByRole('listitem')
      .filter((item) => within(item).queryByText(/^Met “/));
    expect(passes).toHaveLength(2);
    for (const pass of passes)
      expect(pass.querySelector('.tone-met')).toBeNull();
  });
  it('has no green rule in a failed check when another check has no answer', () => {
    const failed = savedCheck('failed, newest', 'Strict gate');
    show(completedScan, failed, [savedCheck('error, newest', 'Other gate')]);
    const met = screen.getAllByText('Met');
    expect(met.length).toBeGreaterThan(0);
    for (const row of met) expect(row).toHaveClass('tone-plain');
    for (const row of screen.getAllByText('Not met'))
      expect(row).toHaveClass('tone-not-met');
  });
});
