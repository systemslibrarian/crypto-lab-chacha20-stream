import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createReuseChallenge, type NonceMode } from './reuse-challenge';
import { withReading } from './reading';

/** Encrypt zeros to obtain the reused keystream, then remove it from the target. */
export const PYTHON_KEYSTREAM_ATTACK = `def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    chosen = oracle.encrypt(bytes(len(ciphertext)))
    keystream = bytes.fromhex(chosen["ciphertext"])
    return xor(ciphertext, keystream)
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    # TODO: use oracle.encrypt(message: bytes) to recover the message.
    _ = oracle.encrypt(bytes(1))
    return bytes(len(ciphertext))
`;

const javascriptShape = `async function attack(oracle) {
  const target = await oracle.target(null);
  return new Uint8Array(target.ciphertext.length / 2);
}`;

const pythonApiHint =
  'def recover(oracle) -> bytes returns the exact secret-message bytes. target(None) returns nonce and ciphertext as hex. encrypt(message: bytes) returns nonce and ciphertext as hex; at most four calls, each 1 to 64 bytes.';

function exercise(
  id: string,
  mode: NonceMode,
  label: string,
  description: string,
  prediction: string,
  explanation: string,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    inputHint:
      'Each trial samples a fresh 32-byte key, target nonce and five-word message. The checker accepts only the exact sampled message bytes.',
    apiHint:
      'async function attack(oracle) returns Uint8Array and may call target(null) and encrypt(Uint8Array).',
    metric: {
      kind: 'recovery',
      explanation:
        'Recovery success is the fraction of fresh trials whose returned bytes exactly equal the sampled message. The Wilson interval describes sampling variation for this toy experiment.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Recover the secret five-word message from its nonce and ChaCha20 ciphertext.',
      budget: 'One target lookup and at most four chosen-plaintext encryptions of 1 to 64 bytes.',
      predict: prediction,
    }),
    starter: javascriptShape,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: javascriptShape,
      pythonSource: PYTHON_KEYSTREAM_ATTACK,
      title: 'Encrypt zeros, then XOR away the reused keystream',
      prediction,
      explanation,
    },
    createGame: () => createReuseChallenge(mode),
  };
}

export const reuseExercises: readonly StudentExercise<Uint8Array>[] = [
  exercise(
    'chacha-reused',
    'reused',
    'One key-and-nonce pair for every message',
    'The sender repeats the target nonce for every chosen plaintext.',
    'Success exactly 1: encrypting zero bytes exposes the same keystream used on the target.',
    'ChaCha20 XORs plaintext with a key-, nonce- and counter-dependent keystream. With the nonce repeated, the zero plaintext reveals the target keystream byte for byte.',
  ),
  exercise(
    'chacha-fresh',
    'fresh',
    'Control: a fresh 96-bit nonce for each message',
    'The sender keeps the key but draws a new nonce for every chosen plaintext.',
    'Success is at most 2^−232 per trial in the independent-keystream model because every generated target has at least 29 bytes; expect zero successes at this lab’s N.',
    'The zero plaintext is encrypted under a different nonce, so it reveals a different keystream. Exact recovery would require every accidental byte to match.',
  ),
];

export function mountReuseChallenge(host: HTMLElement): void {
  const panel = document.createElement('section');
  panel.id = 'challenge';
  panel.className = 'student-workspace';
  panel.setAttribute('aria-label', 'Challenge');
  host.append(panel);
  mountStudentWorkspace(panel, {
    exercises: reuseExercises,
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python recovery attack and measure what changes when one ChaCha20 nonce is reused.',
    intro:
      'A stream cipher hides a message by XORing it with a keystream. You can ask the same sender to encrypt bytes you choose, then return the hidden message exactly. Comparing a repeated nonce with fresh nonces makes the failure mechanism—and its control—directly measurable.',
    rules:
      'Every trial samples a fresh key, target nonce and generated message. Invalid calls, a wrong return type, an exception, an unfinished query or a timeout fail closed. These results demonstrate this chosen-plaintext toy game; they do not claim that full-round ChaCha20 is cryptanalytically broken.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and game. Python runs in a dedicated worker with an external deadline; a timeout terminates that worker and a later Run starts clean.',
    traceHint:
      'The transcript records only call counts, nonce policy and message length after scoring. It never exports keys, plaintexts, random state or keystream bytes.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict the repeated-nonce and fresh-nonce results before running code.',
        'Use a chosen all-zero message to expose a keystream.',
        'Run the same program in both modes and compare the Wilson intervals.',
        'Explain why changing only the nonce changes the recovery result.',
      ],
      handIn:
        'Submit your Python program, predictions, run history and Wilson intervals, plus a paragraph distinguishing nonce reuse from a break of full-round ChaCha20.',
      link: {
        href: 'https://github.com/systemslibrarian/crypto-lab-chacha20-stream/blob/main/docs/attack-challenge.md',
        label: 'Instructor and student worksheet',
      },
    },
    defaultTrials: 50,
    maxTrials: 500,
    pythonKit: { href: 'chacha20-stream-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'chacha20-stream-nonce-reuse-experiment.json',
  });
}
