import { readFile } from 'node:fs/promises';
import { completedScan, expect, sbomBytes, scanId, test } from './fixtures';
test('submits an image and follows queued/running/completed automatically', async ({
  page,
  api,
}) => {
  api.progress = true;
  await page.goto('/scans');
  await page
    .getByLabel('Image reference')
    .fill('docker.io/library/alpine:3.20.0');
  await page.getByRole('button', { name: 'Submit scan', exact: true }).click();
  await expect(page).toHaveURL(new RegExp('/scans/' + scanId));
  await expect(
    page.getByRole('heading', { name: 'Waiting to start' }),
  ).toBeVisible();
  await expect(
    page.getByRole('heading', { name: /^Scanning, / }),
  ).toBeVisible();
  await expect(
    page.getByRole('heading', { name: 'Doesn’t meet “Release gate”' }),
  ).toBeVisible({ timeout: 10000 });
  expect(api.posts).toEqual([
    {
      path: '/api/v1/scans',
      body: { image_reference: 'docker.io/library/alpine:3.20.0' },
    },
  ]);
});
test('pages and filters packages, and keeps the view after a reload', async ({
  page,
  api,
}) => {
  await page.goto('/scans/' + scanId);
  await expect(page.getByText('Packages 1 to 20 of 45')).toBeVisible();
  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(page).toHaveURL(/\?offset=20$/);
  await expect(
    page.getByRole('button', { name: /^package-21 / }),
  ).toBeVisible();
  await page.getByRole('button', { name: 'Critical 1', exact: true }).click();
  await expect(page).toHaveURL(/\?severity=CRITICAL$/);
  await page.reload();
  await expect(
    page.getByRole('button', { name: 'Critical 1', exact: true }),
  ).toHaveAttribute('aria-pressed', 'true');
  await expect(
    page.getByRole('button', { name: /^package-01 / }),
  ).toBeVisible();
  await expect(page.getByText('Packages 1 to 1 of 1')).toHaveCount(0);
  await page.goBack();
  await expect(
    page.getByRole('button', { name: /^package-21 / }),
  ).toBeVisible();
  expect(api.posts).toHaveLength(0);
});

test('keeps the scroll position while the packages reload', async ({
  page,
  api,
}) => {
  void api;
  await page.setViewportSize({ width: 1280, height: 700 });
  await page.goto('/scans/' + scanId);
  await page.getByRole('button', { name: /^package-01 / }).click();
  const more = page.getByRole('button', { name: 'Show 5 more' });
  await more.scrollIntoViewIfNeeded();
  const before = await page.evaluate(() => window.scrollY);
  expect(before).toBeGreaterThan(0);
  await more.click();
  await expect(
    page.getByText('Showing 25 of 25 in this package'),
  ).toBeInViewport();
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThanOrEqual(
    before,
  );
});

for (const width of [390, 1440])
  test(`a new page of packages starts at the top of the list at ${width}px`, async ({
    page,
    api,
  }) => {
    void api;
    await page.setViewportSize({ width, height: 800 });
    await page.goto('/scans/' + scanId);
    for (const [button, first] of [
      ['Next page', 'package-21'],
      ['Previous page', 'package-01'],
    ]) {
      await page.getByRole('button', { name: button }).click();
      const list = page.getByRole('group', { name: /^Packages \d/ });
      await expect(list).toBeFocused();
      await expect(
        list.getByRole('button', { name: new RegExp(`^${first} `) }),
      ).toBeInViewport({ ratio: 1 });
    }
  });

for (const reducedMotion of ['reduce', 'no-preference'] as const)
  test(`moves to a new page of packages with motion: ${reducedMotion}`, async ({
    page,
    api,
  }) => {
    void api;
    await page.emulateMedia({ reducedMotion });
    await page.addInitScript(() => {
      const original = Element.prototype.scrollIntoView;
      Element.prototype.scrollIntoView = function (options) {
        document.documentElement.dataset.scroll = (
          options as ScrollIntoViewOptions
        ).behavior;
        original.call(this, options);
      };
    });
    await page.goto('/scans/' + scanId);
    await page.getByRole('button', { name: 'Next page' }).click();
    await expect(page.locator('html')).toHaveAttribute(
      'data-scroll',
      reducedMotion === 'reduce' ? 'instant' : 'smooth',
    );
  });

test('downloads the exact bytes of the software list', async ({
  page,
  api,
}) => {
  void api;
  await page.goto('/scans/' + scanId + '?tab=details');
  const downloadEvent = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download software list' }).click();
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toBe(scanId + '.cdx.json');
  expect(await readFile((await download.path())!, 'utf8')).toBe(sbomBytes);
});

test('scanning again fills in the form and submits nothing by itself', async ({
  page,
  api,
}) => {
  await page.goto('/scans/' + scanId);
  await page.getByRole('link', { name: 'Scan again' }).click();
  const input = page.getByLabel('Image reference');
  await expect(input).toHaveValue(completedScan.image_reference);
  await expect(input).toBeFocused();
  await page.reload();
  await expect(input).toHaveValue(completedScan.image_reference);
  await expect(page.getByRole('link', { name: 'alpine:3.20.0' })).toBeVisible();
  expect(api.posts).toHaveLength(0);
});

test('reconnects by itself after losing contact', async ({ page, api }) => {
  api.progress = true;
  await page.goto('/scans/' + scanId);
  await expect(
    page.getByRole('heading', { name: 'Waiting to start' }),
  ).toBeVisible();
  api.error = 'unavailable';
  const notice = page.locator('.lost-contact');
  await expect(notice).toBeVisible();
  api.error = null;
  await expect(
    page.getByRole('heading', { name: 'Doesn’t meet “Release gate”' }),
  ).toBeVisible({ timeout: 10000 });
  await expect(notice).toHaveCount(0);
  expect(api.posts).toHaveLength(0);
});

for (const error of ['malformed', 'unavailable', 'missing'] as const) {
  test('shows ' + error + ' API failure', async ({ page, api }) => {
    api.error = error;
    await page.goto('/scans/' + scanId);
    await expect(
      page.getByRole('heading', {
        name:
          error === 'missing' ? 'Scan not found' : 'Couldn’t load this scan',
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByRole('tablist')).toHaveCount(0);
  });
}
test('a missing software list does not hide the rest of the scan', async ({
  page,
  api,
}) => {
  api.error = 'sbom';
  await page.goto('/scans/' + scanId + '?tab=details');
  await expect(
    page.getByText(/^It couldn’t be made for this scan: it took too long\./),
  ).toBeVisible();
  await expect(
    page.getByRole('button', { name: 'Download software list' }),
  ).toHaveCount(0);
  await expect(page.getByText(scanId, { exact: true })).toBeVisible();
  await page.getByRole('tab', { name: 'Vulnerabilities' }).click();
  await expect(
    page.getByRole('button', { name: /^package-01 / }),
  ).toBeVisible();
});

test('queue rejection explains capacity without resubmission', async ({
  page,
  api,
}) => {
  api.error = 'capacity';
  await page.goto('/scans');
  await page
    .getByLabel('Image reference')
    .fill('docker.io/library/alpine:3.20.0');
  await page.getByRole('button', { name: 'Submit scan', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText(
    'The scan queue is full.',
  );
  await expect(page.getByText(/may have been saved/)).toHaveCount(0);
  expect(api.posts).toHaveLength(1);
  await expect(page).toHaveURL(/\/scans(?:\?|$)/);
});

for (const width of [390, 1440])
  test(`the fix filter looks like the severity filter at ${width}px`, async ({
    page,
    api,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    const all = page.getByRole('button', { name: 'All 69', exact: true });
    const fix = page.getByRole('button', { name: 'Fix available 35 of 69' });
    const look = (button: typeof all) =>
      button.evaluate((element) => {
        const { backgroundColor, boxShadow, fontSize, height } =
          getComputedStyle(element);
        return { backgroundColor, boxShadow, fontSize, height };
      });
    await expect(all).toHaveAttribute('aria-pressed', 'true');
    const pressed = await look(all);
    const before = await fix.boundingBox();
    await fix.click();
    await expect(page).toHaveURL(/\?has_fix=true$/);
    await expect(
      page.getByText('31 packages have a fix available, most severe first.'),
    ).toBeVisible();
    await page.mouse.move(0, 0);
    await expect.poll(() => look(fix)).toEqual(pressed);
    // The smaller counts must not move the button from under the pointer.
    await expect(
      page.getByRole('button', { name: 'All 35', exact: true }),
    ).toBeVisible();
    expect(await fix.boundingBox()).toEqual(before);
    expect(api.posts).toHaveLength(0);
  });

test('a selected filter stays readable with system colors, also under the pointer', async ({
  page,
  api,
}) => {
  await page.emulateMedia({ forcedColors: 'active' });
  await page.goto('/scans/' + scanId);
  const fix = page.getByRole('button', { name: /^Fix available/ });
  await fix.click();
  await expect(fix).toHaveAttribute('aria-pressed', 'true');
  await fix.hover();
  const colors = () =>
    fix.evaluate((button) => {
      const system = document.createElement('i');
      system.style.cssText = 'background: Highlight; color: HighlightText';
      document.body.append(system);
      const used = [button, system].map((element) => {
        const { backgroundColor, color } = getComputedStyle(element);
        return `${color} on ${backgroundColor}`;
      });
      system.remove();
      return used[0] === used[1] ? 'system' : used[0];
    });
  await expect.poll(colors).toBe('system');
  // Otherwise the browser puts a plate behind the text, in the same color.
  await expect(fix).toHaveCSS('forced-color-adjust', 'none');
  expect(api.posts).toHaveLength(0);
});

for (const width of [320, 375, 390])
  test(`counts in the thousands are fully visible at ${width}px`, async ({
    page,
    api,
  }) => {
    api.scan = {
      ...completedScan,
      vulnerabilities: {
        total: 28888,
        with_fix: 14444,
        counts: {
          CRITICAL: 5555,
          HIGH: 5555,
          MEDIUM: 6666,
          LOW: 5556,
          UNKNOWN: 5556,
        },
      },
    };
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    await expect(
      page.getByRole('button', { name: 'Fix available 14,444 of 28,888' }),
    ).toBeVisible();
    const cutOff = await page
      .locator('.filter-buttons button')
      .evaluateAll((buttons) =>
        buttons
          .filter((button) => {
            const count = button.querySelector('.count')!;
            return (
              count.getBoundingClientRect().right >
              button.getBoundingClientRect().right - 4
            );
          })
          .map((button) => button.textContent),
      );
    expect(cutOff).toEqual([]);
  });
