import type { Page } from '@playwright/test';

/** Visible text with less than 4.5:1 contrast, or smaller than 12px. */
export function hardToRead(page: Page) {
  return page.evaluate(() => {
    const canvas = document.createElement('canvas').getContext('2d', {
      willReadFrequently: true,
    })!;
    const rgba = (color: string) => {
      canvas.clearRect(0, 0, 1, 1);
      canvas.fillStyle = color;
      canvas.fillRect(0, 0, 1, 1);
      return [...canvas.getImageData(0, 0, 1, 1).data];
    };
    const luminance = (color: number[]) =>
      color
        .slice(0, 3)
        .map((value) => value / 255)
        .map((value) =>
          value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4,
        )
        .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const background = (start: Element) => {
      for (let item: Element | null = start; item; item = item.parentElement) {
        const color = rgba(getComputedStyle(item).backgroundColor);
        if (color[3] === 255) return color;
      }
      return [255, 255, 255];
    };
    const found: string[] = [];
    const texts = document.createTreeWalker(
      document.body,
      NodeFilter.SHOW_TEXT,
    );
    while (texts.nextNode()) {
      const element = texts.currentNode.parentElement!;
      const text = texts.currentNode.textContent!.trim();
      const box = element.getBoundingClientRect();
      if (
        !text ||
        box.width <= 1 ||
        box.bottom <= 0 ||
        !element.checkVisibility({ visibilityProperty: true }) ||
        element.closest('.sr-only, :disabled')
      )
        continue;
      const style = getComputedStyle(element);
      const [light, dark] = [rgba(style.color), background(element)]
        .map(luminance)
        .sort((a, b) => b - a);
      const contrast = (light + 0.05) / (dark + 0.05);
      if (contrast < 4.5 || parseFloat(style.fontSize) < 12)
        found.push(`${text}: ${contrast.toFixed(2)}, ${style.fontSize}`);
    }
    return found;
  });
}

/** Controls of the page content that are less than 44px high or wide. */
export function smallTargets(page: Page) {
  return page.evaluate(() =>
    [
      ...document.querySelectorAll(
        'main :is(a[href], button, select, summary, input:not([type="checkbox"]), label:has(input))',
      ),
    ]
      .filter((element) => element.checkVisibility())
      .map((element) => ({
        name: element.textContent!.trim(),
        box: element.getBoundingClientRect(),
      }))
      .filter(({ box }) => Math.round(box.height) < 44 || box.width < 44)
      .map(({ name, box }) => `${name}: ${box.width} x ${box.height}`),
  );
}

export function overflows(page: Page) {
  return page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth,
  );
}
