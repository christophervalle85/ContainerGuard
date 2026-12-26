import { hardToRead, overflows, smallTargets } from './audit';
import { completedScan, expect, test } from './fixtures';
import {
  counts,
  evaluation,
  failedScan,
  scanId,
  unfinishedScan,
} from '../fixtures';
import { otherPolicyId } from '../policyFixtures';

test('keyboard skip link reaches the main content and form controls are labeled', async ({
  page,
  api,
}) => {
  void api;
  await page.goto('/scans');
  await page.keyboard.press('Tab');
  await expect(
    page.getByRole('link', { name: 'Skip to content' }),
  ).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main-content')).toBeFocused();
  await page.getByLabel('Image reference').focus();
  await expect(page.getByLabel('Image reference')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(
    page.getByRole('button', { name: 'Submit scan', exact: true }),
  ).toBeFocused();
});

test('tabs and packages work with the keyboard and show where focus is', async ({
  page,
  api,
}) => {
  await page.goto('/scans/' + scanId);
  await page.getByRole('tab', { name: 'Vulnerabilities' }).focus();
  await page.keyboard.press('ArrowRight');
  const checks = page.getByRole('tab', { name: 'Policy checks' });
  await expect(checks).toBeFocused();
  await expect(checks).toHaveAttribute('aria-selected', 'true');
  expect(
    await checks.evaluate((element) => getComputedStyle(element).outlineStyle),
  ).toBe('solid');
  // One Tab leaves the tab list for the panel instead of the next tab.
  await page.keyboard.press('Tab');
  await expect(
    page.getByRole('tabpanel', { name: 'Policy checks' }),
  ).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Home');
  const row = page.getByRole('button', { name: /^package-01 / });
  await row.focus();
  await page.keyboard.press('Enter');
  await expect(row).toHaveAttribute('aria-expanded', 'true');
  const more = page.getByRole('button', { name: 'Show 5 more' });
  await more.focus();
  await page.keyboard.press('Enter');
  await expect(
    page.getByText('Showing 25 of 25 in this package'),
  ).toBeFocused();
  expect(api.posts).toHaveLength(0);
});

const unsupported = {
  ...completedScan,
  operating_system: { family: 'debian', version: '9.8', support_ended: true },
};
const nothing = {
  ...completedScan,
  package_count: 0,
  vulnerabilities: { total: 0, with_fix: 0, counts: counts() },
};
const older = {
  latest_policy_version_id: otherPolicyId,
  latest_version_number: 2,
};
const generous = {
  max_critical: 5000,
  max_high: 5000,
  require_sbom: false,
  unknown_severity_action: 'ignore',
} as const;
const longName = 'a'.repeat(120);
const states = {
  'a long name without spaces': [
    { ...unsupported, image_reference: `docker.io/library/${longName}:1` },
    [evaluation({ counts: counts(1), policy_name: longName })],
    '',
  ],
  'everything that can apply to a result': [
    { ...unsupported, completed_at: '2020-01-01T00:00:00Z' },
    [
      evaluation({
        ...older,
        counts: counts(31, 82),
        rule_snapshot: generous,
      }),
    ],
    '',
  ],
  'a policy that has changed': [
    completedScan,
    [evaluation({ ...older, counts: counts(1) })],
    '?tab=checks',
  ],
  'a policy that is not met': [
    unsupported,
    [evaluation({ counts: counts(1) })],
    '',
  ],
  'a policy that is met': [unsupported, [evaluation()], ''],
  'a scan without a check': [completedScan, [], ''],
  'no saved checks': [completedScan, [], '?tab=checks'],
  'policy checks': [
    completedScan,
    [evaluation({ counts: counts(1) }), evaluation({ evaluation_id: scanId })],
    '?tab=checks',
  ],
  details: [completedScan, [evaluation()], '?tab=details'],
  'nothing to check': [nothing, [evaluation({ evaluator_version: 1 })], ''],
  'a scan that is running': [unfinishedScan, [], ''],
  'a failed scan': [failedScan, [], ''],
} as const;
for (const [name, [scan, evaluations, query]] of Object.entries(states))
  for (const width of [390, 1440])
    test(`${name} is readable and fits at ${width}px`, async ({
      page,
      api,
    }) => {
      api.scan = scan;
      api.evaluations = [...evaluations];
      await page.setViewportSize({ width, height: 900 });
      await page.goto(`/scans/${scanId}${query}`);
      await expect(page.locator('.verdict h2:visible')).toBeVisible();
      await expect(page.getByText(/^Loading/)).toHaveCount(0);
      const row = page.getByRole('button', { name: /^package-01 / });
      if (query === '' && scan.vulnerabilities?.total) {
        await row.click();
        await expect(page.getByText('CVE-2023-20')).toBeVisible();
      }
      expect(await overflows(page)).toBe(false);
      expect(await hardToRead(page)).toEqual([]);
      if (width === 390) expect(await smallTargets(page)).toEqual([]);
    });

for (const [width, height] of [
  [390, 44],
  [1440, 40],
])
  test(`the buttons in the box are ${height}px high at ${width}px`, async ({
    page,
    api,
  }) => {
    api.scan = { ...completedScan, image_reference: `library/${longName}:1` };
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    const box = page.locator('.verdict');
    const heightOf = async (name: string) =>
      (await box.locator('.do-next > *').getByText(name).boundingBox())!.height;
    await expect(box.getByText('Scan a newer version')).toBeVisible();
    expect(await heightOf('Scan a newer version')).toBe(height);
    // Nothing runs out of the box.
    expect(
      await box.evaluate(
        (element) => element.scrollWidth - element.clientWidth,
      ),
    ).toBe(0);
    api.error = 'unavailable';
    await page.reload();
    expect(
      (await box.getByRole('button', { name: 'Try again' }).boundingBox())!
        .height,
    ).toBe(height);
  });
