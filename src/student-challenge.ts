import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createReuseChallenge, type NonceMode } from './reuse-challenge';

/** Ask for an encryption of zeros: under a reused nonce, its ciphertext is the keystream. */
export const KEYSTREAM_ATTACK = `async function attack(oracle) {
  const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
  const { ciphertext } = await oracle.target(null);
  const c = hex(ciphertext);
  const zeros = new Uint8Array(c.length);
  const ks = hex((await oracle.encrypt(zeros)).ciphertext);   // 0 XOR keystream = keystream
  return String.fromCharCode(...c.map((b, i) => b ^ ks[i]));
}`;

const starter = `async function attack(oracle) {
  // await oracle.target(null) → { nonce, ciphertext } (hex) of the secret message.
  // await oracle.encrypt(bytes) → { nonce, ciphertext } (hex) from the same sender; at most 4, up to 64 bytes.
  // Return the secret message exactly, as a string.
  const { nonce, ciphertext } = await oracle.target(null);
  return '';   // replace with your own recovery
}`;

const apiHint = 'async function attack(oracle) → the secret message. await oracle.target(null) → { nonce, ciphertext }; await oracle.encrypt(Uint8Array) → { nonce, ciphertext } (4 calls).';

function exercise(id: string, mode: NonceMode, label: string, description: string, worked: StudentExercise<string>['worked']): StudentExercise<string> {
  return {
    id, label, description, apiHint, starter, worked,
    inputHint: 'Each game draws a fresh key and a secret message of five generated words. You see its ciphertext and may have the same sender encrypt messages you choose.',
    metric: { kind: 'forgery' },
    createGame: () => createReuseChallenge(mode),
  };
}

export const reuseExercises: readonly StudentExercise<string>[] = [
  exercise('chacha-reused', 'reused', 'One (key, nonce) for every message',
    'The sender’s nonce is stuck: every message, yours and the secret one, is encrypted with the same key and nonce, as in the nonce-reuse panel above.',
    {
      source: KEYSTREAM_ATTACK,
      title: 'Encrypt zeros, get the keystream',
      prediction: 'Success 1. ChaCha20 is a stream cipher: ciphertext = plaintext XOR keystream, and the keystream depends only on the key, nonce and counter. With them reused, the ciphertext of all-zero bytes is the keystream itself, and XORing it with the secret ciphertext returns the message.',
      explanation: 'One known or chosen plaintext under the reused nonce is enough. Without one, the two ciphertexts still XOR to the XOR of the plaintexts, which is what crib-dragging attacks.',
    }),
  exercise('chacha-fresh', 'fresh', 'Control: a fresh 96-bit nonce per message',
    'The same sender and key, but every message gets its own random nonce, as RFC 8439 requires.',
    {
      source: KEYSTREAM_ATTACK,
      title: 'The same program with fresh nonces',
      prediction: 'Success 0. Your zeros are encrypted under a different nonce, so their keystream is unrelated to the secret message’s. XORing them gives bytes that match the message with probability 2^−8 per byte, far below one in a million for any message here.',
      explanation: 'This is the control. Fresh nonces under one key keep every keystream independent, which is exactly the property ChaCha20’s security rests on. Random 96-bit nonces stay safe for about 2^32 messages per key.',
    }),
];

export function mountReuseChallenge(parent: HTMLElement): void {
  const panel = document.createElement('section');
  panel.id = 'attack-challenge';
  panel.setAttribute('aria-label', 'Student Attack Challenge');
  parent.append(panel);
  mountStudentWorkspace(panel, {
    exercises: reuseExercises,
    heading: 'Attack Challenge: read a message under a reused nonce',
    kicker: 'WRITE, PREDICT, TEST',
    intro: 'Write your own attack on nonce reuse in JavaScript. Each game hides a message under a fresh ChaCha20 key; your program may have the same sender encrypt its own messages. Predict how often it recovers the secret, then see what a fresh nonce changes.',
    rules: 'Each game draws a fresh key and message. Your program returns a string. A win means it equals the secret message exactly; the shared runner calls this a forgery-style success rate. A fifth encryption, an exception or a timeout aborts the batch.',
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the nonce-reuse panel above and note what XORing the two ciphertexts gives.',
        'Write the keystream program and predict its success under a reused nonce.',
        'Run it with fresh nonces and explain the result.',
        'Change the program to use a known message instead of zeros, and explain why that works too.',
      ],
      handIn: 'Submit your program, predictions, exported JSON, batch history and Wilson intervals, and a paragraph on why a stream cipher must never reuse a (key, nonce) pair.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-chacha20-stream/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 50,
    maxTrials: 500,
    exportFilename: 'chacha20-stream-nonce-reuse-experiment.json',
  });
}
