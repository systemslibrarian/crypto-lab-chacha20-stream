/**
 * Challenge: every mutation below breaks the challenger or checker and must be
 * caught by its named owning assertion. A mutation must typecheck, change the
 * production entry bundle and fail semantically; unrelated build failures do
 * not count. The source is restored and reverified before evidence is written.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'chacha20-stream-challenge-mutations-'));
const C = 'src/reuse-challenge.ts';
const TESTS = ['src/reuse-challenge.test.ts'];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([C].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

const schemaOwner = 'enforces call and result schemas, 4-query limit, and sticky failures';
/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  'scorer accepts any answer': 'encrypts the secret with RFC 8439 ChaCha20 under the drawn key and nonce',
  'control reuses the nonce': 'fresh: every encryption draws a new nonce from the platform',
  'reused exercise uses fresh nonces': 'reused: the sender encrypts chosen bytes under the target’s own nonce',
  'word choice biased': 'picks five words, one per random byte, by its low 5 bits',
  'target not encrypted under its nonce': 'encrypts the secret with RFC 8439 ChaCha20 under the drawn key and nonce',
  'unknown mode accepted': 'rejects unknown modes and malformed random source output',
  'malformed randomness accepted': 'rejects unknown modes and malformed random source output',
  'fifth encryption permitted': schemaOwner,
  'empty chosen message accepted': schemaOwner,
  'oversized chosen message accepted': schemaOwner,
  'wrong chosen type accepted': schemaOwner,
  'non-null target accepted': schemaOwner,
  'forgotten sticky failure': schemaOwner,
  'wrong result type accepted': schemaOwner,
  'empty result accepted': schemaOwner,
  '65-byte result accepted': schemaOwner,
  'scored with a query outstanding': 'rejects a result while a query is outstanding, and closes after finish',
  'game stays open after finish': 'rejects a result while a query is outstanding, and closes after finish',
  'limit checked before length': 'checks type, then length, then the limit, as the kit does',
  '64-byte chosen message refused': 'accepts exactly 1 and exactly 64 chosen bytes, and four encryptions',
  '64-byte answer refused': 'accepts exactly 1 and exactly 64 chosen bytes, and four encryptions',
  'scorer ignores the bytes': 'the same length with one byte changed loses',
  'scorer accepts a prefix': 'the secret with a byte more or a byte less loses',
  'win shown with the loss text': 'the exact bytes win, with the page texts',
  'record leaks the secret': 'the post-game record and transcript hold counts and lengths, never the key, message or keystream',
  'record miscounts encryptions': 'the post-game record and transcript hold counts and lengths, never the key, message or keystream',
  'transcript shows the keystream': 'the post-game record and transcript hold counts and lengths, never the key, message or keystream',
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ['scorer accepts any answer', [[C, 'const won = guess.length === secretBytes.length && guess.every((byte, index) => byte === secretBytes[index]);', 'const won = guess.length >= 0;']]],
  ['control reuses the nonce', [[C, "const nonce = mode === 'reused' ? targetNonce : fresh(platform, 12);", "const nonce = mode !== ('none' as NonceMode) ? targetNonce : fresh(platform, 12);"]]],
  ['reused exercise uses fresh nonces', [[C, "const nonce = mode === 'reused' ? targetNonce : fresh(platform, 12);", "const nonce = mode === ('none' as NonceMode) ? targetNonce : fresh(platform, 12);"]]],
  ['word choice biased', [[C, '(b) => WORDS[b & 31]', '(b) => WORDS[(b >> 1) & 31]']]],
  ['target not encrypted under its nonce', [[C, 'getKeystream(key, targetNonce, secretBytes.length)', 'getKeystream(key, new Uint8Array(12), secretBytes.length)']]],
  ['unknown mode accepted', [[C, 'if (!MODES.includes(mode)) throw', 'if (false && !MODES.includes(mode)) throw']]],
  ['malformed randomness accepted', [[C, "if (!(out instanceof Uint8Array) || out.length !== length) throw", "if (!(out instanceof Uint8Array) || false) throw"]]],
  ['fifth encryption permitted', [[C, 'if (encryptions >= ENCRYPT_LIMIT) throw', 'if (encryptions > ENCRYPT_LIMIT) throw']]],
  ['empty chosen message accepted', [[C, 'arg.length < 1 || arg.length > MAX_CHOSEN_BYTES', 'arg.length < 0 || arg.length > MAX_CHOSEN_BYTES']]],
  ['oversized chosen message accepted', [[C, 'arg.length < 1 || arg.length > MAX_CHOSEN_BYTES', 'arg.length < 1 || arg.length > MAX_CHOSEN_BYTES + 1']]],
  ['wrong chosen type accepted', [
    [C, 'if (!(arg instanceof Uint8Array)) throw', "if (!(arg instanceof Uint8Array) && typeof arg !== 'string') throw"],
    [C, 'message = arg.slice();', 'message = (arg as Uint8Array).slice();'],
  ]],
  ['non-null target accepted', [[C, 'if (arg !== null) return fail', 'if (false && arg !== null) return fail']]],
  ['forgotten sticky failure', [[C, 'if (failure) throw failure;', 'if (false) throw failure;']]],
  ['wrong result type accepted', [
    [C, 'if (!(raw instanceof Uint8Array)) return fail', "if (!(raw instanceof Uint8Array) && typeof raw !== 'string') return fail"],
    [C, 'return raw.slice();', 'return (raw as Uint8Array).slice();'],
  ]],
  ['empty result accepted', [[C, 'raw.length < 1 || raw.length > MAX_CHOSEN_BYTES', 'raw.length < 0 || raw.length > MAX_CHOSEN_BYTES']]],
  ['65-byte result accepted', [[C, 'raw.length < 1 || raw.length > MAX_CHOSEN_BYTES', 'raw.length < 1 || raw.length > MAX_CHOSEN_BYTES + 1']]],
  ['scored with a query outstanding', [[C, 'if (pending !== 0) return fail(', 'if (false) return fail(']]],
  ['game stays open after finish', [[C, "if (closed) throw new Error('This game is already closed.');", "if (closed && failure) throw new Error('This game is already closed.');"]]],
  ['limit checked before length', [[C,
    "          if (arg.length < 1 || arg.length > MAX_CHOSEN_BYTES) throw new RangeError(`A message to encrypt must have 1 to ${MAX_CHOSEN_BYTES} bytes.`);\n          if (encryptions >= ENCRYPT_LIMIT) throw new RangeError(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);",
    "          if (encryptions >= ENCRYPT_LIMIT) throw new RangeError(`This game encrypts at most ${ENCRYPT_LIMIT} messages.`);\n          if (arg.length < 1 || arg.length > MAX_CHOSEN_BYTES) throw new RangeError(`A message to encrypt must have 1 to ${MAX_CHOSEN_BYTES} bytes.`);"]]],
  ['64-byte chosen message refused', [[C, 'arg.length < 1 || arg.length > MAX_CHOSEN_BYTES', 'arg.length < 1 || arg.length >= MAX_CHOSEN_BYTES']]],
  ['64-byte answer refused', [[C, 'raw.length < 1 || raw.length > MAX_CHOSEN_BYTES', 'raw.length < 1 || raw.length >= MAX_CHOSEN_BYTES']]],
  ['scorer ignores the bytes', [[C, 'const won = guess.length === secretBytes.length && guess.every((byte, index) => byte === secretBytes[index]);', 'const won = guess.length === secretBytes.length;']]],
  ['scorer accepts a prefix', [[C, 'const won = guess.length === secretBytes.length && guess.every((byte, index) => byte === secretBytes[index]);', 'const won = guess.every((byte, index) => byte === secretBytes[index]);']]],
  ['win shown with the loss text', [[C, "detail: won ? 'Your bytes are exactly the secret five-word message.'", "detail: won ? 'Your bytes are not exactly the secret five-word message.'"]]],
  ['record leaks the secret', [[C, 'record: { construction: mode, encryptions, length: secretBytes.length }', 'record: { construction: mode, encryptions, length: secretBytes.length, secret }']]],
  ['record miscounts encryptions', [[C, 'record: { construction: mode, encryptions, length: secretBytes.length }', 'record: { construction: mode, encryptions: ENCRYPT_LIMIT, length: secretBytes.length }']]],
  ['transcript shows the keystream', [[C, 'output: `nonce ${out.nonce.slice(0, 8)}…`', 'output: `nonce ${out.nonce.slice(0, 8)}… ${out.ciphertext}`']]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  validationCommand: 'npm run build',
  baselineBundle: null,
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restoredBundle: null,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function productionBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const candidates = readdirSync(assets)
    .filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name))
    .map((name) => join(assets, name))
    .filter((file) => statSync(file).isFile());
  if (candidates.length !== 1) throw new Error(`Expected one production index bundle; found ${candidates.length}.`);
  return { file: candidates[0].slice(temporary.length + 1), sha256: digest(readFileSync(candidates[0])) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baselineBundle = productionBundle();
  evidence.baselineBundle = baselineBundle;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === baselineBundle.sha256) throw new Error(`Mutation ${name} did not change the production bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((test) => test.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((message) => message.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((test) => test !== owner).map((test) => test.name),
      typecheckPassed: true,
      buildPassed: true,
      bundle: mutatedBundle,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  const restoredBundle = productionBundle();
  evidence.restoredBundle = restoredBundle;
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, source]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(source)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(source));
  if (!evidence.restored) throw new Error('The restored bundle, tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  const report = JSON.stringify(evidence, null, 2) + '\n';
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), report);
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), report);
  rmSync(temporary, { recursive: true, force: true });
}
