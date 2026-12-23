import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { BUDGET, INPUT_HINT, PYTHON_API_HINT, PYTHON_KEYSTREAM_ATTACK, PYTHON_STARTER, reuseExercises } from './student-challenge';
import { ENCRYPT_LIMIT, MAX_CHOSEN_BYTES, WORDS } from './reuse-challenge';

const kit = resolve('python');
const read = (path: string): string => readFileSync(resolve(kit, path), 'utf8');

// The kit's tests need Python 3.10 or newer (standard library only). Where no
// such python3 is installed, the last test below is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('ships the same starter, worked solution and helpers as the page', () => {
    expect(read('starters/recover.py')).toBe(PYTHON_STARTER);
    expect(read('solutions/keystream.py')).toBe(PYTHON_KEYSTREAM_ATTACK);
    expect(read('labkit/helpers.py')).toBe(readFileSync('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py', 'utf8'));
  });

  it('states the same limits and word list as the page game', () => {
    const game = read('labkit/game.py');
    expect(game).toContain(`ENCRYPT_LIMIT = ${ENCRYPT_LIMIT}\n`);
    expect(game).toContain(`MAX_CHOSEN_BYTES = ${MAX_CHOSEN_BYTES}\n`);
    const words = [...read('labkit/words.py').matchAll(/"([a-z]+)"/g)].map((match) => match[1]);
    expect(words).toEqual([...WORDS]);
  });

  it.skipIf(!pythonReady)('passes its own tests (python -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 120_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 150_000);
});

describe('panel texts', () => {
  it('give the game limits from the constants', () => {
    for (const text of [PYTHON_API_HINT, BUDGET]) {
      expect(text).toContain(`1 to ${MAX_CHOSEN_BYTES} bytes`);
      expect(text).toContain(`at most ${ENCRYPT_LIMIT}`);
    }
    expect(PYTHON_STARTER).toContain(`1 to ${MAX_CHOSEN_BYTES} bytes,\n    # at most ${ENCRYPT_LIMIT} calls`);
    // The shared Python runner stops a game after 1,024 oracle requests; the kit uses the same limit.
    expect(readFileSync('node_modules/crypto-lab-hidden-bit/src/student/python/runtime.ts', 'utf8')).toContain('seen.size >= 1_024');
    expect(read('run_game.py')).toContain('MAX_REQUESTS = 1_024 ');
    expect(BUDGET).toContain('at most 1,024 in one game');
    expect(INPUT_HINT).toContain(`list of ${WORDS.length} words`);
    expect(INPUT_HINT).toContain('(29 to 39 bytes)');
    const lengths = WORDS.map((word) => word.length);
    expect([5 * Math.min(...lengths) + 4, 5 * Math.max(...lengths) + 4]).toEqual([29, 39]);
  });

  it('ask a question before the run and give the answer only with the worked solution', () => {
    expect(reuseExercises.map((exercise) => exercise.id)).toEqual(['chacha-reused', 'chacha-fresh']);
    for (const exercise of reuseExercises) {
      expect(exercise.card!.predict.trim().endsWith('?')).toBe(true);
      expect(exercise.card!.predict).not.toMatch(/\d+ ?%/);
      expect(exercise.worked!.prediction).toMatch(/^Success rate \d+%/);
    }
  });

  it('starter has no attack: it never encrypts zero bytes and returns zero bytes', () => {
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER).not.toMatch(/xor\(|bytes\(len\(ciphertext\)\)\)/);
    expect(PYTHON_KEYSTREAM_ATTACK).toContain('oracle.encrypt(bytes(len(ciphertext)))');
  });
});
