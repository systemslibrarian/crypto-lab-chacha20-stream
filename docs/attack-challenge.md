# Attack Challenge: read a message under a reused nonce

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section at the end of the live page. It runs in the shared Crypto Lab student
runner (`crypto-lab-hidden-bit`), pinned at a reviewed commit.

## The game

1. Each game draws a fresh 256-bit ChaCha20 key, a 96-bit nonce and a secret
   message of five generated words, then shows the message's ciphertext and
   nonce.
2. The program may have the same sender encrypt up to 4 messages of its own,
   each 1 to 64 bytes.
3. **It wins by returning the secret message exactly.**

| Exercise | Sender's nonce policy |
|---|---|
| Reused | the target's nonce, for every message |
| Control | a fresh random 96-bit nonce per message (RFC 8439) |

## Predictions, worked out before the code

| Program | Exercise | Predicted success |
|---|---|---|
| Encrypt zeros, XOR their ciphertext with the target | Reused | 1: the zeros' ciphertext is the target's keystream |
| Same program | Control | 0: the keystreams are unrelated, so a match needs 2^−8 per byte |

## How the checker is tested

`src/reuse-challenge.test.ts` covers the following:

- **The target.** It decrypts with `@noble/ciphers` ChaCha20 under the drawn
  key and nonce to the drawn message, and only that message wins.
- **The sender's nonces.** The reused sender uses the target's nonce even when
  a spare nonce is offered; the control sender takes a new one.
- **The secret message.** Each of its five words comes from one random byte.
- **The rules.** Encryption limits and sizes are enforced with exact messages.
  Failures are sticky. No answer is scored while a query is outstanding.
- **The worked program.** It recovers every message under reuse and none under
  fresh nonces.

`npm run test:student-mutations` applies 10 mutations to the challenger. Each
must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.
