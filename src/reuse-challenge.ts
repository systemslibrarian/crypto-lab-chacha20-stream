/**
 * Nonce-reuse game for the student Challenge.
 *
 * Each game draws a fresh ChaCha20 key, target nonce and secret message, and
 * shows the target nonce and ciphertext. The program may have the same sender
 * encrypt messages of its choice, and must return the secret message bytes exactly.
 *
 *   reused  the sender encrypts everything under one (key, nonce): keystream reuse
 *   fresh   the sender draws a fresh 96-bit nonce for every message (the fixed version, the control)
 *
 * Every text a student sees is also in python/fixtures/messages.json, which the
 * kit's game uses too; both test suites compare against that file.
 */
import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { getKeystream, toHex } from './cipher';

export type NonceMode = 'reused' | 'fresh';
export const MODES: readonly NonceMode[] = ['reused', 'fresh'];
export const ENCRYPT_LIMIT = 4;
export const MAX_CHOSEN_BYTES = 64;

/** Words for the secret message: generated text, so no message can be looked up. */
export const WORDS = [
  'river', 'lantern', 'copper', 'meadow', 'signal', 'harbor', 'violet', 'engine', 'garden', 'silver',
  'winter', 'candle', 'orchard', 'falcon', 'marble', 'thunder', 'velvet', 'compass', 'quarry', 'ember',
  'glacier', 'saddle', 'beacon', 'willow', 'canyon', 'pepper', 'mirror', 'anchor', 'bramble', 'cobalt',
  'tunnel', 'pocket',
] as const;

export interface ReusePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: ReusePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

function fresh(platform: ReusePlatform, length: number): Uint8Array {
  const out = platform.randomBytes(length);
  if (!(out instanceof Uint8Array) || out.length !== length) throw new Error('Random source returned an invalid byte string.');
  return out;
}

/** Five words, each chosen by the low 5 bits of one random byte (32 words: uniform). */
export function secretMessage(platform: ReusePlatform): string {
  return Array.from(fresh(platform, 5), (b) => WORDS[b & 31]).join(' ');
}

const encoder = new TextEncoder();
const xor = (data: Uint8Array, keystream: Uint8Array): Uint8Array => data.map((b, i) => b ^ keystream[i]!);

export async function createReuseChallenge(mode: NonceMode, platform: ReusePlatform = webPlatform): Promise<StudentGame<Uint8Array>> {
  if (!MODES.includes(mode)) throw new TypeError('Unknown construction.');
  const key = fresh(platform, 32);
  const targetNonce = fresh(platform, 12);
  const secret = secretMessage(platform);
  const secretBytes = encoder.encode(secret);
  const target = { nonce: toHex(targetNonce), ciphertext: toHex(xor(secretBytes, getKeystream(key, targetNonce, secretBytes.length))) };
  const transcript: StudentQuery[] = [];
  let encryptions = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const parseResult = (raw: unknown): Uint8Array => {
    checkOpen();
    if (!(raw instanceof Uint8Array)) return fail(new TypeError('Return the secret message as bytes.'));
    if (raw.length < 1 || raw.length > MAX_CHOSEN_BYTES) return fail(new TypeError(`Return the secret message as 1 to ${MAX_CHOSEN_BYTES} bytes.`));
    return raw.slice();
  };
  return {
    oracles: Object.freeze({
      target: async (arg: unknown) => {
        checkOpen();
        if (arg !== null) return fail(new TypeError('Call target(None), with None as its only argument.'));
        return { ...target };
      },
      encrypt: async (arg: unknown) => {
        checkOpen();
        let message: Uint8Array;
        try {
          if (!(arg instanceof Uint8Array)) throw new TypeError('encrypt expects one bytes value, for example oracle.encrypt(bytes(8)).');
          if (arg.length < 1 || arg.length > MAX_CHOSEN_BYTES) throw new RangeError(`A message to encrypt must have 1 to ${MAX_CHOSEN_BYTES} bytes.`);
          if (encryptions >= ENCRYPT_LIMIT) throw new RangeError(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);
          encryptions += 1;
          message = arg.slice();
        } catch (error) {
          return fail(error);
        }
        pending += 1;
        try {
          await Promise.resolve();
          const nonce = mode === 'reused' ? targetNonce : fresh(platform, 12);
          const out = { nonce: toHex(nonce), ciphertext: toHex(xor(message, getKeystream(key, nonce, message.length))) };
          checkOpen();
          transcript.push({ method: 'encrypt', input: `${message.length} bytes`, output: `nonce ${out.nonce.slice(0, 8)}…` });
          return out;
        } catch (error) {
          return fail(error);
        } finally {
          pending -= 1;
        }
      },
    }),
    parseResult,
    finish: (answer: Uint8Array) => {
      const guess = parseResult(answer);
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));
      closed = true;
      const won = guess.length === secretBytes.length && guess.every((byte, index) => byte === secretBytes[index]);
      return {
        won,
        title: won ? 'Secret message recovered exactly' : 'Not the secret message',
        detail: won ? 'Your bytes are exactly the secret five-word message.' : 'Your bytes are not exactly the secret five-word message.',
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: mode, encryptions, length: secretBytes.length },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
