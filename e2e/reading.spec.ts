import { test, expect } from '@playwright/test';

for (const width of [1280, 390, 320]) {
  test(`reading and the first teaching panel fit at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');
    const reading = page.locator('#further-reading');
    await expect(reading).toBeVisible();
    await expect(reading.getByRole('link', { name: 'doi:10.1007/3-540-48910-X_16', exact: true }))
      .toHaveAttribute('href', 'https://doi.org/10.1007/3-540-48910-X_16');
    expect(await reading.evaluate((element) => element.closest('main, details, [hidden]') === null))
      .toBe(true);
    await expect(page.locator('#start-here')).toBeVisible();
    expect(await page.locator('#start-here').evaluate((element) => {
      const bounds = element.getBoundingClientRect();
      return bounds.left >= 0 && bounds.right <= innerWidth;
    })).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}
