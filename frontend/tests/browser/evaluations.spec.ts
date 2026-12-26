import { evaluation } from '../fixtures';
import {
  completedScan,
  expect,
  failedCheck,
  scanId,
  secondVersion,
  test,
  version,
} from './fixtures';

test('checks a scan against a policy version from a later page', async ({
  page,
  api,
}) => {
  api.versions = Array.from({ length: 101 }, (_, index) => ({
    ...secondVersion,
    policy_version_id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    version_number: 102 - index,
  }));
  api.versions.push(version);
  api.evaluations = [];
  await page.goto('/scans/' + scanId + '?tab=checks');
  const panel = page.getByRole('tabpanel', { name: 'Policy checks' });
  await expect(panel.getByText('No policy checks yet')).toBeVisible();
  await panel.getByLabel('Version').selectOption(version.policy_version_id);
  await expect(panel).toContainText('up to 5 high');
  expect(api.posts).toHaveLength(0);
  await panel.getByRole('button', { name: 'Check against policy' }).click();
  const heading = panel.getByRole('heading', {
    name: 'Didn’t meet “Release gate” A newer version exists',
  });
  await expect(heading).toBeFocused();
  expect(api.posts).toEqual([
    {
      path: `/api/v1/scans/${scanId}/evaluations`,
      body: { policy_version_id: version.policy_version_id },
    },
  ]);
  await page.reload();
  await expect(heading).toBeVisible();
  await expect(
    panel.getByRole('row', { name: 'Critical None 1 Not met' }),
  ).toBeVisible();
  expect(api.posts).toHaveLength(1);
});

test('checks the newest version of a policy that has changed', async ({
  page,
  api,
}) => {
  api.evaluations = [
    evaluation({
      latest_policy_version_id: secondVersion.policy_version_id,
      latest_version_number: 2,
    }),
  ];
  await page.goto('/scans/' + scanId);
  const box = page.locator('.verdict');
  await expect(box.getByRole('heading')).toHaveText(
    'Not checked against the newest “Release gate”',
  );
  expect(api.posts).toHaveLength(0);
  await box.getByRole('button', { name: 'Check version 2' }).click();
  await expect(box.getByRole('heading')).toHaveText(
    'Doesn’t meet “Release gate”',
  );
  await expect(box).toBeFocused();
  expect(api.posts.map(({ body }) => body)).toEqual([
    { policy_version_id: secondVersion.policy_version_id },
  ]);
});

for (const width of [390, 1440])
  test(`the tabs stay in place when the result arrives at ${width}px`, async ({
    page,
    api,
  }) => {
    api.scan = {
      ...completedScan,
      operating_system: {
        family: 'debian',
        version: '9.8',
        support_ended: true,
      },
    };
    api.checksDelay = 1500;
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    const top = () =>
      page.getByRole('tablist').evaluate((tabs) => {
        return tabs.getBoundingClientRect().top;
      });
    await expect(page.getByText('Loading the policy result')).toBeVisible();
    const before = await top();
    await expect(page.locator('.verdict h2:visible')).toHaveText(
      'Doesn’t meet “Release gate”',
    );
    expect(Math.abs((await top()) - before)).toBeLessThanOrEqual(12);
  });

// Fonts differ between systems, so the text must also be able to wrap elsewhere.
for (const [width, letterSpacing, count] of [
  [390, '0', 2],
  [390, '0', 1],
  [390, '0.07em', 2],
  [390, '0.07em', 1],
  [768, '0', 1],
  [1440, '0', 2],
] as const)
  test(`the check button stays in place once it is shown at ${width}px, letter spacing ${letterSpacing}, versions: ${count}`, async ({
    page,
    api,
  }) => {
    api.evaluations = [];
    api.versions = api.versions.slice(0, count);
    api.versionsDelay = 1500;
    await page.setViewportSize({ width, height: 900 });
    // Note where the button and the tabs are in every frame.
    await page.addInitScript((letterSpacing) => {
      const seen = { button: [] as string[], tabs: [] as number[] };
      Object.assign(window, { seen });
      const place = (selector: string) =>
        document.querySelector(selector)?.getBoundingClientRect();
      const look = () => {
        document.documentElement.style.letterSpacing = letterSpacing;
        const button = place('.verdict .pick button');
        const at = button && `${button.left}, ${button.top}`;
        if (at && at !== seen.button.at(-1)) seen.button.push(at);
        // The first one is unseen: it keeps the room while the menus load.
        if (place('.pick')) seen.tabs.push(place('[role="tablist"]')!.top);
        requestAnimationFrame(look);
      };
      requestAnimationFrame(look);
    }, letterSpacing);
    const versions = page.waitForResponse(/\/versions/);
    await page.goto('/scans/' + scanId);
    const box = page.locator('.verdict');
    await expect(box.getByText('Loading the policy result')).toBeVisible();
    // Without it, the places below would only be noted afterwards.
    await expect(box.locator('.verdict-space .pick')).toBeAttached();
    await versions;
    await expect(box.getByLabel('Version')).toBeVisible();
    await expect(
      box.getByRole('button', { name: 'Check against policy' }),
    ).toBeEnabled();
    // Two frames, so that the last position is noted too.
    const { button, tabs } = await page.evaluate(async () => {
      for (let frame = 0; frame < 2; frame++)
        await new Promise(requestAnimationFrame);
      return (
        window as unknown as { seen: { button: string[]; tabs: number[] } }
      ).seen;
    });
    expect(button).toHaveLength(1);
    expect(Math.max(...tabs) - Math.min(...tabs)).toBeLessThanOrEqual(12);
  });

test('a check without an answer reads as neither a pass nor a fail', async ({
  page,
  api,
}) => {
  api.evaluations = [
    evaluation({ outcome: 'error', counts: failedCheck.counts }),
  ];
  await page.goto('/scans/' + scanId);
  await expect(
    page.getByRole('heading', { name: 'No answer for “Release gate”' }).first(),
  ).toBeVisible();
  await expect(
    page.getByText(/this is neither a pass nor a fail/).first(),
  ).toBeVisible();
  await expect(page.getByText(/meets? “Release gate”/i)).toHaveCount(0);
});
