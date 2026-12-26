import { expect, scanId, secondVersion, test, version } from './fixtures';

for (const [width, height] of [
  [390, 44],
  [701, 40],
  [768, 40],
  [1440, 40],
])
  test(`the menus and the button in the box line up at ${width}px`, async ({
    page,
    api,
  }) => {
    api.evaluations = [];
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    const box = page.locator('.verdict');
    const policy = box.getByRole('combobox', { name: 'Policy' });
    await expect(policy).toBeVisible();
    await expect(box.getByText('Policy', { exact: true })).toBeVisible();
    await expect(box.getByText('Version', { exact: true })).toBeVisible();
    const places = await Promise.all(
      [
        policy,
        box.getByRole('combobox', { name: 'Version' }),
        box.getByRole('button', { name: 'Check against policy' }),
      ].map(async (control) => (await control.boundingBox())!),
    );
    expect(places.map((place) => place.height)).toEqual([
      height,
      height,
      height,
    ]);
    // Side by side with room for it, otherwise one below the other.
    expect(new Set(places.map(({ x }) => x)).size).toBe(width === 390 ? 1 : 3);
    expect(new Set(places.map(({ y }) => y)).size).toBe(width === 390 ? 3 : 1);
  });

for (const width of [390, 1440])
  test(`an open menu hangs below its field and works with the keyboard at ${width}px`, async ({
    page,
    api,
  }) => {
    api.evaluations = [];
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/scans/' + scanId);
    const menu = page
      .locator('.verdict')
      .getByRole('combobox', { name: 'Version' });
    await expect(menu).toHaveValue(secondVersion.policy_version_id);
    await menu.focus();
    await page.keyboard.press('Space');
    const field = (await menu.boundingBox())!;
    const chosen = menu.getByRole('option').first();
    const first = (await chosen.boundingBox())!;
    expect(
      await chosen.evaluate((option) => getComputedStyle(option).color),
    ).toBe('rgb(24, 87, 182)');
    await expect
      .poll(() =>
        menu.evaluate((select) => getComputedStyle(select).borderColor),
      )
      .toBe('rgb(24, 87, 182)');
    // 4px between the field and the list, then its border and padding.
    expect(first.y - (field.y + field.height)).toBeCloseTo(9, 0);
    expect(first.x - field.x).toBeCloseTo(5, 0);
    expect(first.width).toBeCloseTo(field.width - 10, 0);
    expect(first.height).toBeGreaterThanOrEqual(width === 390 ? 44 : 36);
    await page.keyboard.press('ArrowDown');
    const second = menu.getByRole('option', { name: 'Version 1' });
    await expect(second).toBeFocused();
    expect(
      await second.evaluate((option) => getComputedStyle(option).outlineStyle),
    ).toBe('solid');
    await page.keyboard.press('Enter');
    await expect(menu).toHaveValue(version.policy_version_id);
    await expect(menu).toBeFocused();
  });
