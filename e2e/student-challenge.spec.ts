import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = `def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    # Zero bytes XOR keystream = keystream: the reply is the keystream itself.
    chosen = oracle.encrypt(bytes(len(ciphertext)))
    keystream = bytes.fromhex(chosen["ciphertext"])
    # (message XOR keystream) XOR keystream = message.
    return xor(ciphertext, keystream)
`;

async function enter(page: Page): Promise<void> {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toBeVisible();
}

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function scan(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target.join(' ')) })), label).toEqual([]);
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, final placement, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('main > #challenge-host')).toBeVisible();
    await expect(page.locator('main > :last-child')).toHaveId('challenge-host');
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'chacha20-stream-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('worked Python recovery reaches the independently derived predictions', async ({ page }) => {
    await enter(page);
    await select(page, 'chacha-reused');
    await loadWorked(page);
    await expect(page.locator('#student-code')).toHaveValue(SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
    await select(page, 'chacha-fresh');
    await page.locator('#student-code').fill(SOLUTION);
    expect(await runBatch(page, 10)).toBe(0);
    // Control: the same program without the key idea (it encrypts 0x01 bytes, not zero bytes) loses on the reused nonce too.
    const control = SOLUTION.replace('oracle.encrypt(bytes(len(ciphertext)))', "oracle.encrypt(b'\\x01' * len(ciphertext))");
    expect(control).not.toBe(SOLUTION);
    await select(page, 'chacha-reused');
    await page.locator('#student-code').fill(control);
    expect(await runBatch(page, 10)).toBe(0);
  });

  test('the page converts values as the kit does: bytearray and helpers work, lists and a missing argument are refused', async ({ page }) => {
    await enter(page);
    await select(page, 'chacha-reused');
    await page.locator('#student-code').fill([
      'def recover(oracle) -> bytes:',
      '    c = hex(oracle.target(None)["ciphertext"])',
      '    k = hex(oracle.encrypt(bytearray(fill(len(c))))["ciphertext"])',
      '    return bytearray(xor(c, k))',
      '',
    ].join('\n'));
    expect(await runBatch(page, 10)).toBe(10);
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    oracle.encrypt([0, 0, 0])\n    return b"x"\n', 'encrypt expects one bytes value, for example oracle.encrypt(bytes(8)).'],
      ['def recover(oracle) -> bytes:\n    oracle.target()\n    return b"x"\n', 'Call target(None), with None as its only argument.'],
      ['def recover(oracle) -> bytes:\n    for _ in range(5):\n        oracle.encrypt(b"a")\n    return b"x"\n', 'This game encrypts at most 4 messages.'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
  });

  test('a Challenge link lands below the sticky header, and code shows -> as two characters', async ({ page }) => {
    await enter(page);
    await page.waitForTimeout(500);
    const header = await page.locator('.cl-topbar').boundingBox();
    const title = await page.locator('#challenge h2').boundingBox();
    expect(header).not.toBeNull();
    expect(title!.y).toBeGreaterThanOrEqual(header!.y + header!.height);
    await page.goto('./');
    await page.locator('.challenge-callout a').click();
    await page.waitForTimeout(500);
    const afterClick = await page.locator('#challenge h2').boundingBox();
    expect(afterClick!.y).toBeGreaterThanOrEqual(header!.height);
    for (const selector of ['#student-code', '#challenge']) {
      expect(await page.locator(selector).evaluate((node) => getComputedStyle(node).fontVariantLigatures)).toBe('none');
    }
    // Python lines never wrap in the editor or the worked solution: a wrapped line would look less indented.
    for (const selector of ['#student-code', 'pre:has(#student-worked-code)']) {
      expect(await page.locator(selector).first().evaluate((node) => getComputedStyle(node).whiteSpace)).toBe('pre');
    }
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"wrong"\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"changed"\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    return "not bytes"\n', 'Return the secret message as bytes'],
      ['def recover(oracle) -> bytes:\n    oracle.encrypt(b"")\n    return b"x"\n', '1 to 64 bytes'],
      ["def recover(oracle) -> bytes:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"clean worker"\n');
    await runBatch(page, 10);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef recover(oracle) -> bytes:\n    return b"x"\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"wrong"\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'chacha20-stream-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page, 10);
  });

  test('Share my solution puts only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    await select(page, 'chacha-fresh');
    const source = 'def recover(oracle) -> bytes:\n    return b"shared"\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-exercise')).toHaveValue('chacha-fresh');
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [{ width: 1280, height: 900 }, { width: 390, height: 844 }]) {
    test(`Challenge result and error pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return b"wrong"\n');
      await runBatch(page, 10);
      await scan(page, 'Challenge complete');
      await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return "wrong"\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await scan(page, 'Challenge error');
    });
  }
});
