# Challenge: recover a message after nonce reuse

Worksheet for instructors and students. The **Challenge** is the last part of
the live page. Students write Python that runs in the page, in the shared Crypto
Lab runner pinned to commit `b70969fc88ded0ca8c983a9d1874f720072fbbd8` with
Pyodide 314.0.8. The downloadable kit in `python/` plays the same game on a
student's own computer.

## The game

```python
def recover(oracle) -> bytes:
    ...
```

Each game draws a new random 32-byte key, a new 12-byte target nonce and a new
secret message: five words from a fixed list of 32 words, joined by single
spaces (29 to 39 bytes). The sender encrypts the message with ChaCha20 (RFC 8439,
block counter 0) under the key and the target nonce.

- `oracle.target(None)` returns the target nonce and ciphertext as hex text. It
  may be called as often as the program needs; all oracle calls together are
  limited to 1,024 in one game.
- `oracle.encrypt(message)` encrypts 1 to 64 chosen bytes under the same key and
  returns their nonce and ciphertext as hex text. A game allows at most four
  calls.
- The program wins only if it returns exactly the secret message bytes.

There are two constructions:

- **Reused nonce** (`chacha-reused`, kit `--mode reused`): the sender uses the
  target nonce for every chosen message.
- **Fixed** (`chacha-fresh`, kit `--mode fresh`): the sender draws a new random
  nonce for every chosen message. This is the control.

A broken rule (a wrong argument, a fifth call, a message of 0 or more than 64
bytes), a wrong return type, an error in the program, an oracle call that was
not awaited or more than 4 seconds in one game stops the run. That game counts as an error,
never as a win or a loss, also when the program catches the error.

## Predictions, worked out before running

| Program | Construction | Expected success rate |
|---|---|---|
| Encrypt zero bytes and XOR the reply with the target ciphertext | Reused nonce | 100%: the reply is the target keystream |
| The same program | Fixed | 0% in practice: it wins only if two keystreams from different nonces agree in 29 or more bytes, at most 2^−232 per game |
| Any program that only guesses five words of the list | Either | At most 11 in 2^25 per game (about 1 in 3 million): one best guess for each of the 11 possible message lengths |

The page shows the success rate with a Wilson 95% interval. The result shows a
misuse of ChaCha20 (a repeated nonce) in this chosen-plaintext game. It is not a
break of ChaCha20.

## Fixtures and checks

`python/fixtures/vectors.json` pins the RFC 8439 encryption vector whose input
spans more than one 64-byte block; the page's implementation and the kit's own
ChaCha20 both reproduce it, and the kit also reproduces RFC 8439 Appendix A.2
Test Vector #1 (block counter 0). `python/fixtures/messages.json` holds every
text that a student sees; the page game and the kit game must use exactly these
texts, and both test suites check it. Unit, kit and browser tests check that:

- the target is the secret encrypted under the drawn key and target nonce;
- the reused construction uses the target nonce, and the fixed one draws a new
  nonce for every message;
- only the exact bytes win: one changed byte, one byte more or one byte less
  loses;
- the four-call and 1-to-64-byte limits hold on both sides, checked in the same
  order (type, then length, then the limit), and a caught refusal still ends the
  game;
- the record after a game holds counts and lengths only, never the key, the
  message or the keystream;
- the kit runs the program in a separate process that holds no game, with the
  page's 4-second and 1,024-call limits and the page's value conversions; and
- the worked program wins with the reused nonce, loses on the fixed version, and
  a control without the zero message loses.

`mutations/check-student-challenge.mjs` makes 27 deliberate mistakes in the page
game; each one must make its named test fail.

## Further reading

- **Stream-cipher construction:** Daniel J. Bernstein, “ChaCha, a variant of Salsa20,” author manuscript, 28 January 2008 — [official source](https://cr.yp.to/chacha/chacha-20080128.pdf) (no DOI).
- **ChaCha20 encryption, vectors and Challenge:** Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018 — [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439).
- **Nonce-reuse attack demo:** Joshua Mason, Kathryn Watkins, Jason M. Eisner and Adam Stubblefield, “A Natural Language Approach to Automated Cryptanalysis of Two-time Pads,” Proceedings of the 13th ACM Conference on Computer and Communications Security (CCS), 2006, pp. 235–244 — [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435).
- **Challenge:** Mathy Vanhoef and Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (CCS), 2017, pp. 1313–1328 — [doi:10.1145/3133956.3134027](https://doi.org/10.1145/3133956.3134027).
- **Implementation attack boundaries:** Alexandre Adomnicai, Jacques J. A. Fournier and Laurent Masson, “Bricklayer Attack: A Side-Channel Analysis on the ChaCha Quarter Round,” Lecture Notes in Computer Science, 2017, pp. 65–84 — [doi:10.1007/978-3-319-71667-1_4](https://doi.org/10.1007/978-3-319-71667-1_4).
- **Implementation attack boundaries:** S.V. Dilip Kumar, Sikhar Patranabis, Jakub Breier, Debdeep Mukhopadhyay, Shivam Bhasin, Anupam Chattopadhyay and Anubhab Baksi, “A Practical Fault Attack on ARX-Like Ciphers with a Case Study on ChaCha20,” 2017 Workshop on Fault Diagnosis and Tolerance in Cryptography (FDTC), 2017, pp. 33–40 — [doi:10.1109/fdtc.2017.14](https://doi.org/10.1109/fdtc.2017.14).
- **Reduced-round research trace:** Jean-Philippe Aumasson, Simon Fischer, Shahram Khazaei, Willi Meier and Christian Rechberger, “New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba,” Fast Software Encryption, Lecture Notes in Computer Science, 2008, pp. 470–488 — [doi:10.1007/978-3-540-71039-4_30](https://doi.org/10.1007/978-3-540-71039-4_30).
- **Reduced-round research trace:** Antonio Flórez-Gutiérrez and Yosuke Todo, “Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing,” Lecture Notes in Computer Science, 2025, pp. 427–457 — [doi:10.1007/978-3-031-91107-1_15](https://doi.org/10.1007/978-3-031-91107-1_15).
