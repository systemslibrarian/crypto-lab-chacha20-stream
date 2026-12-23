import { expect, test } from '@playwright/test';

const expected = [
  ['Official source (no DOI)', 'https://cr.yp.to/chacha/chacha-20080128.pdf'],
  ['doi:10.17487/rfc8439', 'https://doi.org/10.17487/rfc8439'],
  ['doi:10.1145/1180405.1180435', 'https://doi.org/10.1145/1180405.1180435'],
  ['doi:10.1145/3133956.3134027', 'https://doi.org/10.1145/3133956.3134027'],
  ['doi:10.1007/978-3-319-71667-1_4', 'https://doi.org/10.1007/978-3-319-71667-1_4'],
  ['doi:10.1109/fdtc.2017.14', 'https://doi.org/10.1109/fdtc.2017.14'],
  ['doi:10.1007/978-3-540-71039-4_30', 'https://doi.org/10.1007/978-3-540-71039-4_30'],
  ['doi:10.1007/978-3-031-91107-1_15', 'https://doi.org/10.1007/978-3-031-91107-1_15'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
});
