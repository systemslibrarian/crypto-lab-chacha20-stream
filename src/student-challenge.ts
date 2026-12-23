import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createReuseChallenge, ENCRYPT_LIMIT, MAX_CHOSEN_BYTES, type NonceMode } from './reuse-challenge';
import { withReading } from './reading';

/** Encrypt zeros to obtain the reused keystream, then remove it from the target. */
export const PYTHON_KEYSTREAM_ATTACK = `def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    # Zero bytes XOR keystream = keystream: the reply is the keystream itself.
    chosen = oracle.encrypt(bytes(len(ciphertext)))
    keystream = bytes.fromhex(chosen["ciphertext"])
    # (message XOR keystream) XOR keystream = message.
    return xor(ciphertext, keystream)
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # target(None) gives the secret message in encrypted form:
    # {"nonce": hex text, "ciphertext": hex text}
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    print("secret message:", len(ciphertext), "bytes, nonce", target["nonce"])

    # encrypt(message) encrypts bytes that you choose (1 to 64 bytes,
    # at most 4 calls) and gives back the same kind of dict.
    reply = oracle.encrypt(b"hello")
    print("b'hello' encrypted:", reply["ciphertext"], "nonce", reply["nonce"])

    # TODO: choose what to encrypt, and use the reply to find the secret message.
    return bytes(len(ciphertext))
`;

const javascriptShape = `async function attack(oracle) {
  const target = await oracle.target(null);
  return new Uint8Array(target.ciphertext.length / 2);
}`;

export const PYTHON_API_HINT =
  `def recover(oracle) -> bytes returns the secret message as bytes. oracle.target(None) returns a dict with "nonce" and "ciphertext" of the secret message, both as hex text. oracle.encrypt(message) encrypts your bytes (1 to ${MAX_CHOSEN_BYTES} bytes, at most ${ENCRYPT_LIMIT} calls) and returns the same kind of dict.`;

export const INPUT_HINT =
  'Each game draws a new 32-byte key, a new 12-byte target nonce and a new secret message: five words from a fixed list of 32 words, joined by single spaces (29 to 39 bytes). You win only if you return exactly these bytes.';

export const BUDGET =
  `target(None) as often as you need, and encrypt(...) at most ${ENCRYPT_LIMIT} times, with 1 to ${MAX_CHOSEN_BYTES} bytes each time. All oracle calls together: at most 1,024 in one game.`;

function exercise(
  id: string,
  mode: NonceMode,
  label: string,
  description: string,
  question: string,
  prediction: string,
  explanation: string,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    inputHint: INPUT_HINT,
    apiHint:
      `async function attack(oracle) returns a Uint8Array and may call target(null) and encrypt(Uint8Array) (1 to ${MAX_CHOSEN_BYTES} bytes, at most ${ENCRYPT_LIMIT} calls).`,
    metric: {
      kind: 'recovery',
      explanation:
        'The success rate is the share of games in which your program returned exactly the secret message. The Wilson 95% interval shows how far this rate could move by chance in a sample of this size.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Find the secret five-word message from its ciphertext. The same sender also encrypts messages that you choose.',
      budget: BUDGET,
      predict: question,
    }),
    starter: javascriptShape,
    python: { starter: PYTHON_STARTER, apiHint: PYTHON_API_HINT },
    worked: {
      source: javascriptShape,
      pythonSource: PYTHON_KEYSTREAM_ATTACK,
      title: 'Encrypt zero bytes, then XOR away the reused keystream',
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
    'Reused nonce: the same key and nonce for every message',
    'The sender encrypts every message you send with the same key and the same nonce as the secret message.',
    'Which keystream hides your message, and what comes back when your message is all zero bytes? What success rate do you expect?',
    'Success rate 100%: with the same key and nonce, encrypting zero bytes gives back exactly the keystream that hid the secret message.',
    'ChaCha20 computes ciphertext = message XOR keystream, and the keystream depends only on the key, the nonce and the block counter. Here the sender reuses the target nonce, so your zero bytes get the same keystream, and their ciphertext is that keystream. XOR it with the target ciphertext: the keystream cancels out and the secret message is left. The fixed version, the second construction, draws a new nonce for every message, as RFC 8439 requires.',
  ),
  exercise(
    'chacha-fresh',
    'fresh',
    'Fixed: a new random nonce for every message',
    'The sender keeps the key but draws a new random 12-byte nonce for every message you send. This is how RFC 8439 says ChaCha20 must be used. Use it as the control: run the same program here.',
    'Your message now gets the keystream of a different nonce. Does the program that wins with the reused nonce still win here? What success rate do you expect?',
    'Success rate 0%: this program returns the secret only if the keystream of a new random nonce matches the target keystream in all 29 or more bytes, a chance of at most 2^−232 per game. Even a program that knows the 32 words and guesses wins at most about 1 game in 3 million.',
    'With a new nonce, your zero bytes are encrypted with a different keystream, so XORing the reply with the target ciphertext gives random-looking bytes, not the message. The sender never uses a key and nonce pair twice, so nothing you encrypt tells you anything about the target keystream.',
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
    goal: 'Write a Python program that recovers a secret message when the sender reuses a ChaCha20 nonce.',
    intro:
      'ChaCha20 hides a message by XORing it with a keystream, and the keystream depends only on the key and the nonce. In this game you get one secret message in encrypted form. You may also ask the same sender to encrypt bytes that you choose. Your program must return the secret message exactly.',
    rules:
      `Every game uses a new random key, a new target nonce and a new secret message. Your program may call target(None), and encrypt(...) at most ${ENCRYPT_LIMIT} times with 1 to ${MAX_CHOSEN_BYTES} bytes. These stop the run: a broken rule, a wrong return type, an error in your program, an oracle call that you did not await, or more than 4 seconds in one game. Such a game counts as an error, never as a win. This game shows a mistake in how ChaCha20 is used, not a weakness of ChaCha20 itself.`,
    runtimeHint:
      'Your program starts again from the beginning for every game. Python runs in a separate worker. One game may take at most 4 seconds; after that the worker is stopped, and the next run starts a new one.',
    traceHint:
      'After a game ends, this list shows its encrypt calls: how many bytes you sent and the start of the nonce that was used. The key, the secret message and the keystream are never shown or exported.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down the success rate you expect for each construction.',
        'Encrypt a message of zero bytes as long as the target ciphertext, and look at what comes back.',
        'Run the same program on both constructions and compare the success rates and Wilson intervals.',
        'Explain in two or three sentences why changing only the nonce changes the result.',
      ],
      handIn:
        'Hand in your Python program, your predictions, the success rates you measured with their Wilson intervals, and a short paragraph that explains why this attack needs a reused nonce and does not break ChaCha20 itself.',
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
