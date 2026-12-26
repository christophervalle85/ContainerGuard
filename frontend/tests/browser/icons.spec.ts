import { expect, test } from './fixtures';

test('every icon the page links to is an image', async ({
  page,
  api,
  request,
}) => {
  api.evaluations = [];
  await page.goto('/scans');
  const icons = await page
    .locator('link[rel="icon"], link[rel="apple-touch-icon"]')
    .evaluateAll((links) =>
      links.map((link) => (link as HTMLLinkElement).href),
    );
  expect(icons).toHaveLength(3);
  for (const icon of icons) {
    const response = await request.get(icon);
    // A missing file gets the page itself back, with status 200.
    expect(response.headers()['content-type'], icon).toMatch(/^image\//);
  }
});
