import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { chacha20 } from '@noble/ciphers/chacha.js';
import { createReuseChallenge, ENCRYPT_LIMIT, MAX_CHOSEN_BYTES, secretMessage, WORDS, type NonceMode, type ReusePlatform } from './reuse-challenge';

/** The texts a student sees, shared with the Python kit's game. */
const TEXT = JSON.parse(readFileSync('python/fixtures/messages.json', 'utf8')) as Record<string, string>;

function seeded(seed: number): ReusePlatform {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) & 0xff;
  };
  return { randomBytes: (n) => Uint8Array.from({ length: n }, next) };
}
function scripted(...chunks: number[][]): ReusePlatform {
  return { randomBytes: (n) => { const c = chunks.shift(); if (!c || c.length !== n) throw new Error(`script wanted ${n}`); return Uint8Array.from(c); } };
}
const hex = (h: string) => Uint8Array.from(h.match(/../g)!, (x) => parseInt(x, 16));
async function recover(oracles: Record<string, (arg: unknown) => Promise<unknown>>): Promise<Uint8Array> {
  const target = await oracles.target(null) as { ciphertext: string };
  const ciphertext = hex(target.ciphertext);
  const chosen = await oracles.encrypt(new Uint8Array(ciphertext.length)) as { ciphertext: string };
  const keystream = hex(chosen.ciphertext);
  return ciphertext.map((byte, index) => byte ^ keystream[index]!);
}
async function wins(mode: NonceMode, games: number, seed0: number): Promise<number> {
  let w = 0;
  for (let i = 0; i < games; i++) {
    const game = await createReuseChallenge(mode, seeded(seed0 + i));
    if ((await game.finish(await recover(game.oracles))).won) w++;
  }
  return w;
}
const KEY = new Array(32).fill(7), NONCE = new Array(12).fill(9), WORDBYTES = [0, 1, 2, 33, 31];

describe('nonce-reuse challenger', () => {
  it('picks five words, one per random byte, by its low 5 bits', () => {
    expect(WORDS.length).toBe(32);
    expect(Math.min(...WORDS.map((word) => new TextEncoder().encode(word).length))).toBe(5);
    expect(secretMessage(scripted(WORDBYTES))).toBe('river lantern copper lantern pocket');
  });

  it('rejects unknown modes and malformed random source output', async () => {
    await expect(createReuseChallenge('none' as NonceMode, seeded(1))).rejects.toThrow('Unknown construction.');
    await expect(createReuseChallenge('reused', { randomBytes: (length) => new Uint8Array(length - 1) })).rejects.toThrow('Random source returned an invalid byte string.');
  });

  it('encrypts the secret with RFC 8439 ChaCha20 under the drawn key and nonce', async () => {
    const game = await createReuseChallenge('reused', scripted(KEY, NONCE, WORDBYTES));
    const t = await game.oracles.target(null) as { nonce: string; ciphertext: string };
    expect(t.nonce).toBe('09'.repeat(12));
    const plain = chacha20(Uint8Array.from(KEY), Uint8Array.from(NONCE), hex(t.ciphertext));
    expect(new TextDecoder().decode(plain)).toBe('river lantern copper lantern pocket');
    expect((await game.finish(new TextEncoder().encode('river lantern copper lantern pocket'))).won).toBe(true);
    const wrong = await createReuseChallenge('reused', scripted(KEY, NONCE, WORDBYTES));
    expect((await wrong.finish(new TextEncoder().encode('river lantern copper lantern'))).won).toBe(false);
  });

  it('reused: the sender encrypts chosen bytes under the target’s own nonce', async () => {
    // A spare nonce is on offer; the reused sender must not take it.
    const game = await createReuseChallenge('reused', scripted(KEY, NONCE, WORDBYTES, new Array(12).fill(0x42)));
    const out = await game.oracles.encrypt(new Uint8Array(8)) as { nonce: string; ciphertext: string };
    expect(out.nonce).toBe('09'.repeat(12));
    expect(out.ciphertext).toBe(Buffer.from(chacha20(Uint8Array.from(KEY), Uint8Array.from(NONCE), new Uint8Array(8))).toString('hex'));
  });

  it('fresh: every encryption draws a new nonce from the platform', async () => {
    const other = new Array(12).fill(0x42);
    const game = await createReuseChallenge('fresh', scripted(KEY, NONCE, WORDBYTES, other));
    const out = await game.oracles.encrypt(new Uint8Array(8)) as { nonce: string; ciphertext: string };
    expect(out.nonce).toBe('42'.repeat(12));
    expect(out.ciphertext).toBe(Buffer.from(chacha20(Uint8Array.from(KEY), Uint8Array.from(other), new Uint8Array(8))).toString('hex'));
  });

  it(`enforces call and result schemas, ${ENCRYPT_LIMIT}-query limit, and sticky failures`, async () => {
    const g = await createReuseChallenge('reused', seeded(1));
    for (let i = 0; i < ENCRYPT_LIMIT; i++) await g.oracles.encrypt(new Uint8Array(1));
    await expect(g.oracles.encrypt(new Uint8Array(1))).rejects.toThrow(TEXT.limit);
    await expect(g.oracles.target(null)).rejects.toThrow(TEXT.limit);
    const cases: [string, unknown, string][] = [
      ['encrypt', new Uint8Array(65), TEXT.length],
      ['encrypt', new Uint8Array(0), TEXT.length],
      ['encrypt', 'text', TEXT.notBytes],
      ['encrypt', [0, 0, 0], TEXT.notBytes],
      ['target', 1, TEXT.targetArgument],
      ['target', [], TEXT.targetArgument],
    ];
    for (const [oracle, arg, message] of cases) {
      const g2 = await createReuseChallenge('reused', seeded(2));
      await expect((g2.oracles as Record<string, (x: unknown) => Promise<unknown>>)[oracle](arg)).rejects.toThrow(message);
    }
    const invalidResults: [unknown, string][] = [
      [5, TEXT.answerType],
      ['text', TEXT.answerType],
      [[114, 105], TEXT.answerType],
      [new Uint8Array(0), TEXT.answerLength],
      [new Uint8Array(65), TEXT.answerLength],
    ];
    for (const [answer, message] of invalidResults) {
      const g3 = await createReuseChallenge('reused', seeded(3));
      expect(() => g3.parseResult(answer)).toThrow(message);
    }
  });

  it('rejects a result while a query is outstanding, and closes after finish', async () => {
    const g = await createReuseChallenge('reused', seeded(4));
    const inflight = g.oracles.encrypt(new Uint8Array(1));
    expect(() => g.finish(new Uint8Array([1]))).toThrow('Await every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Await every oracle query before returning an answer.');
    const g2 = await createReuseChallenge('reused', seeded(5));
    g2.finish(new Uint8Array([1]));
    await expect(g2.oracles.target(null)).rejects.toThrow(TEXT.closed);
  });

  it('the limits are the numbers in the texts: 64 bytes and 4 messages', () => {
    expect(MAX_CHOSEN_BYTES).toBe(64);
    expect(ENCRYPT_LIMIT).toBe(4);
    expect(TEXT.length).toBe(`A message to encrypt must have 1 to ${MAX_CHOSEN_BYTES} bytes.`);
    expect(TEXT.limit).toBe(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);
    expect(TEXT.answerLength).toBe(`Return the secret message as 1 to ${MAX_CHOSEN_BYTES} bytes.`);
  });

  it('checks type, then length, then the limit, as the kit does', async () => {
    for (const [arg, message] of [[new Uint8Array(MAX_CHOSEN_BYTES + 1), TEXT.length], ['text', TEXT.notBytes], [new Uint8Array(1), TEXT.limit]] as const) {
      const g = await createReuseChallenge('reused', seeded(7));
      for (let i = 0; i < ENCRYPT_LIMIT; i++) await g.oracles.encrypt(new Uint8Array(1));
      await expect(g.oracles.encrypt(arg)).rejects.toThrow(message);
    }
  });

  it('accepts exactly 1 and exactly 64 chosen bytes, and four encryptions', async () => {
    // A refusal becomes its text, so that a wrong limit fails this assertion and not with the game's own error.
    const g = await createReuseChallenge('reused', seeded(6));
    const lengths: string[] = [];
    for (const size of [1, MAX_CHOSEN_BYTES, 2, 3]) {
      lengths.push(await g.oracles.encrypt(new Uint8Array(size)).then((out) => String((out as { ciphertext: string }).ciphertext.length / 2), String));
    }
    expect(lengths.join(',')).toBe(`1,${MAX_CHOSEN_BYTES},2,3`);
    const judged: string[] = [];
    for (const size of [MAX_CHOSEN_BYTES, 1]) {
      const game = await createReuseChallenge('reused', seeded(8));
      try { judged.push(String(game.parseResult(new Uint8Array(size)).length)); } catch (error) { judged.push(String(error)); }
    }
    expect(judged.join(',')).toBe(`${MAX_CHOSEN_BYTES},1`);
  });
});

describe('the win rule: exactly the secret message bytes', () => {
  const SECRET = new TextEncoder().encode('river lantern copper lantern pocket');
  const game = () => createReuseChallenge('reused', scripted(KEY, NONCE, WORDBYTES));

  it('the exact bytes win, with the page texts', async () => {
    const outcome = await (await game()).finish(SECRET.slice());
    expect([outcome.won, outcome.title, outcome.detail]).toEqual([true, TEXT.wonTitle, TEXT.wonDetail]);
  });

  it('the same length with one byte changed loses', async () => {
    for (const index of [0, 17, SECRET.length - 1]) {
      const wrong = SECRET.slice();
      wrong[index]! ^= 0x20;
      const outcome = await (await game()).finish(wrong);
      expect([outcome.won, outcome.title, outcome.detail]).toEqual([false, TEXT.lostTitle, TEXT.lostDetail]);
    }
  });

  it('the secret with a byte more or a byte less loses', async () => {
    expect((await (await game()).finish(Uint8Array.from([...SECRET, 0x20]))).won).toBe(false);
    expect((await (await game()).finish(SECRET.slice(0, -1))).won).toBe(false);
  });

  it('the post-game record and transcript hold counts and lengths, never the key, message or keystream', async () => {
    const g = await createReuseChallenge('reused', scripted(KEY, NONCE, WORDBYTES));
    const outcome = await g.finish(await recover(g.oracles));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({ construction: 'reused', encryptions: 1, length: SECRET.length });
    expect(outcome.queries).toEqual([{ method: 'encrypt', input: `${SECRET.length} bytes`, output: 'nonce 09090909…' }]);
    const text = JSON.stringify(outcome);
    const keystream = Buffer.from(chacha20(Uint8Array.from(KEY), Uint8Array.from(NONCE), new Uint8Array(SECRET.length))).toString('hex');
    for (const hidden of ['river lantern', Buffer.from(SECRET).toString('hex'), '07'.repeat(32), keystream.slice(0, 16)]) {
      expect(text).not.toContain(hidden);
    }
  });
});

describe('worked program', () => {
  it('recovers every message under a reused nonce', async () => {
    expect(await wins('reused', 30, 100)).toBe(30);
  });
  it('recovers no message under fresh nonces', async () => {
    expect(await wins('fresh', 30, 200)).toBe(0);
  });
});
