import { describe, expect, it } from 'vitest';
import { chacha20 } from '@noble/ciphers/chacha.js';
import { createReuseChallenge, ENCRYPT_LIMIT, secretMessage, WORDS, type NonceMode, type ReusePlatform } from './reuse-challenge';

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
    await expect(g.oracles.encrypt(new Uint8Array(1))).rejects.toThrow(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);
    await expect(g.oracles.target(null)).rejects.toThrow(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);
    const cases: [string, unknown, string][] = [
      ['encrypt', new Uint8Array(65), 'A message to encrypt must have 1 to 64 bytes.'],
      ['encrypt', new Uint8Array(0), 'A message to encrypt must have 1 to 64 bytes.'],
      ['encrypt', 'text', 'encrypt expects a Uint8Array.'],
      ['target', 1, 'Call target(null).'],
    ];
    for (const [oracle, arg, message] of cases) {
      const g2 = await createReuseChallenge('reused', seeded(2));
      await expect((g2.oracles as Record<string, (x: unknown) => Promise<unknown>>)[oracle](arg)).rejects.toThrow(message);
    }
    const invalidResults: [unknown, string][] = [
      [5, 'Return the secret message as bytes.'],
      ['text', 'Return the secret message as bytes.'],
      [new Uint8Array(0), 'Return 1 to 64 secret-message bytes.'],
      [new Uint8Array(65), 'Return 1 to 64 secret-message bytes.'],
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
    await expect(g2.oracles.target(null)).rejects.toThrow('This game is already closed.');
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
