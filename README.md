# crypto-lab-chacha20-stream

## What It Is

ChaCha20 is a 256-bit stream cipher designed by Daniel J. Bernstein, standardized in RFC 8439. It encrypts data by XORing plaintext with a pseudorandom keystream generated from a 256-bit key, a 96-bit nonce, and a 32-bit block counter. The cipher uses an ARX construction (Add-Rotate-XOR) with fixed additions, rotations, and XORs. It avoids secret-indexed lookup tables. Timing and physical leakage still depend on the implementation and device. This demo implements the full ChaCha20 block function from scratch for visualization and uses `@noble/ciphers` for production encrypt/decrypt operations. The hand-rolled engine is pinned to the official **RFC 8439 test vectors** and cross-checked byte-for-byte against `@noble/ciphers`, giving independent checks of the visualized states on the tested inputs (see [Development](#development)).

## When to Use It

- **Software encryption without AES hardware** — ChaCha was designed for efficient software, but relative performance must be measured for the named implementation, compiler and hardware.
- **No secret-indexed lookup tables in the design** — The ARX structure avoids one cache-leak pattern of table-based AES. It does not by itself prove an implementation resistant to timing, power, electromagnetic or fault attacks.
- **TLS and QUIC cipher suites** — ChaCha20-Poly1305 is a first-class cipher suite in TLS 1.3 and the default in QUIC on devices without AES-NI.
- **High-throughput stream encryption** — ChaCha20 produces 64 bytes of keystream per block with simple 32-bit operations, making it efficient for bulk data encryption.
- **Do NOT use ChaCha20 alone for authenticated encryption** — ChaCha20 provides confidentiality only. Always pair it with Poly1305 (or another MAC) to get integrity and authenticity in production systems.
- **Do NOT treat this as production code** — it is a teaching demo; the hand-rolled block function exists for visualization, and real encryption should use the `@noble/ciphers` (or platform crypto) path. On "audited": @noble/ciphers records its latest audit "at version 1.0.0, in Sep 2024, independently, by [cure53]", and this lab pins `^2.4.0`, which that audit does not cover.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-chacha20-stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)**

A plain-language primer opens the page — defining stream cipher, key, nonce, keystream, and XOR, and stating the one equation the rest of the page makes visible: **ciphertext = plaintext ⊕ keystream**. Below it are five interactive sections:

1. **Encrypt / decrypt playground** — generate keys and nonces, type plaintext, and watch ciphertext update live as you type; the Decrypt button proves the round-trip recovery. Directly under the message, a **byte-aligned XOR visual** shows three rows — plaintext, keystream (from the same hand-rolled engine), and their XOR — column by column, so you literally see `ct[i] = pt[i] ⊕ ks[i]` where encryption happens. Hover or arrow-key a column to trace one byte through the XOR.
2. **Keystream visualizer** — 64 bytes shown as a color-coded grid (colour encodes byte *value* only, not meaning) that changes completely when you regenerate the nonce, with an **avalanche readout** quantifying how many of the 512 keystream bits flipped (~50% for an ideal cipher). A **single-bit avalanche** control flips one nonce bit and shows the before/after keystreams side by side, changed cells flagged, so diffusion is felt rather than reported.
3. **Quarter-round stepper** — step or auto-play through all 80 quarter-rounds, watching the 4×4 state matrix mutate cell-by-cell. The four words being mixed are highlighted and labeled `a b c d`, each round is marked column or diagonal, and a **plain-English narration** describes what the current Add–Rotate–XOR step actually does and why alternating column/diagonal rounds produce diffusion.
4. **Nonce-reuse attack demo** — encrypt two messages with the same key+nonce, see how XORing the ciphertexts cancels the keystream, then **crib-drag**: guess one plaintext and watch the other reappear character-by-character, with no key involved.
5. **Challenge** — write `recover(oracle) -> bytes` in Python, run it against games with a reused nonce and with a new nonce for every message, and compare the success rates and their Wilson intervals.

## What Can Go Wrong

- **Nonce reuse (two-time pad)** — Encrypting two messages with the same key and nonce produces identical keystreams, so XORing the ciphertexts yields the XOR of the plaintexts. The demo's Section D demonstrates this directly.
- **Missing authentication** — ChaCha20 is malleable: an attacker can flip bits in the ciphertext and the corresponding plaintext bits flip predictably. Without Poly1305 or another MAC, tampered ciphertext decrypts without any error.
- **Counter overflow** — Raw ChaCha20 has 2³² counter values for 64-byte blocks (256 GiB) when starting at zero. RFC 8439 AEAD reserves block zero for the Poly1305 key, leaving 2³² − 1 payload blocks. Stop before the counter wraps.
- **Nonce uniqueness**. The ordinary playground advances a 96-bit session counter for each encryption and saves the ciphertext with its key and nonce. Reloading generates a new key. Deployed protocols must coordinate nonce allocation among senders that share a key. [RFC 8439 §2.3](https://www.rfc-editor.org/rfc/rfc8439#section-2.3)

## Real-World Usage

- **TLS 1.3 (RFC 9846)** — `TLS_CHACHA20_POLY1305_SHA256` is a SHOULD-implement cipher suite (§9.1 makes only `TLS_AES_128_GCM_SHA256` mandatory), used as the preferred cipher when AES-NI is unavailable.
- **Google QUIC / HTTP/3** — Google chose ChaCha20-Poly1305 for QUIC transport encryption on Android devices lacking AES hardware support.
- **WireGuard VPN** — Uses ChaCha20-Poly1305 as its sole symmetric cipher for tunnel encryption, chosen for its speed and simplicity.
- **OpenSSH** — Supports `chacha20-poly1305@openssh.com` as a transport cipher, widely deployed as the default on many distributions.
- **NaCl / libsodium** — The `crypto_secretbox` API uses XSalsa20-Poly1305 (closely related to XChaCha20), and libsodium also exposes ChaCha20-Poly1305 directly.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-chacha20-stream
cd crypto-lab-chacha20-stream
npm install
npm run dev
```

## Development

```bash
npm install      # install dependencies
npm run dev      # start the Vite dev server
npm test         # run the test suite (Vitest)
npm run build    # type-check + production build
```

### Tests

The suite has six layers, all run in CI before every deploy:

- **Crypto correctness** (`src/chacha20.test.ts`) — verifies the hand-rolled engine against the RFC 8439 §2.1.1 quarter-round and §2.3.2 block test vectors, cross-checks the keystream byte-for-byte against `@noble/ciphers` across multiple blocks, and confirms the encrypt/decrypt round-trip, the two-time-pad XOR property, and the crib-drag recovery.
- **UI integration** (`src/ui.test.ts`) — boots the real UI against `index.html` in a headless DOM and drives every section the way a user would, catching DOM-wiring regressions.
- **Rendered claims** (`e2e/claims.spec.ts`) — drives the production build in Chromium and re-derives every number the page shows. The keystream grid, the Section A XOR exhibit and the fully stepped quarter-round matrix must agree with each other *and* with OpenSSL's ChaCha20 (`node:crypto`), a third implementation sharing no code with this demo. Each avalanche percentage must equal its own bit count over 512, the highlighted cells must be exactly the bytes that changed, and the nonce-reuse leak must equal both `ct1 ⊕ ct2` and `pt1 ⊕ pt2`.
- **Python kit** (`python/tests/test_kit.py`, run by `npm test` through `src/python-kit.test.ts` when Python 3.10 or newer is installed) — 25 tests: the RFC vectors, every rule, limit and refusal text of the game, the separate process that holds the game, the time and call limits, and `run_game.py` as a command.
- **Challenge and reading** (`e2e/student-challenge.spec.ts`, `e2e/reading.spec.ts`) — drives the Python worker through results, lifecycle and named errors, and pins the visible source list outside `<main>`.
- **Accessibility** (`e2e/a11y.spec.ts`) — axe-core WCAG 2.1 A/AA scan of the production build in both themes, with every section driven and every disclosure expanded.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Reduced-round ChaCha context

The live demo links [EUROCRYPT 2025 bit-puncturing research](https://eprint.iacr.org/2025/437), labels reduced-round results and paper estimates, and distinguishes them from full ChaCha20 and from the attacks these labs actually execute. No reduced-round cipher replaces normal encryption.


## Reduced-round research trace

The source-linked research section has a separate 6/7/20-round prefix trace using the public [RFC 8439 §2.3.2 input](https://www.rfc-editor.org/rfc/rfc8439#section-2.3.2). It shows the working matrix before feed-forward and the standard block only at the full 20-round endpoint. This does not run the paper’s bit-puncturing attack or its fractional-round convention. The encryption API and session visualization remain full ChaCha20; research controls cannot select a weaker cipher. ARX structure is not a browser timing-resistance proof.

## Challenge

Students write their own nonce-reuse attack in Python, in the page, in the
shared Crypto Lab runner pinned to commit
`b70969fc88ded0ca8c983a9d1874f720072fbbd8` with Pyodide 314.0.8.

- **What the program gets:** `def recover(oracle) -> bytes:`. `oracle.target(None)`
  returns the target nonce and the ciphertext of a secret message, as hex text.
  `oracle.encrypt(message)` encrypts 1 to 64 chosen bytes under the same key, at
  most four times per game.
- **What it must return:** the secret message as bytes. Each game draws a new
  key, target nonce and message (five words from a list of 32, 29 to 39 bytes);
  only exactly these bytes win.
- **Reused nonce:** the sender uses the target nonce for every chosen message.
  Encrypting zero bytes returns the keystream, and the worked program wins every
  game.
- **Fixed (control):** a new random nonce for every chosen message. The same
  program wins in practice never (at most 2^−232 per game); a program that only
  guesses words wins at most about 1 game in 3 million.

The kit in [`python/`](python/) plays the same game on a student's computer: the
program runs in a separate process, with the page's limits and texts. The game,
the predictions and the checks are described in
[docs/attack-challenge.md](docs/attack-challenge.md).

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Stream-cipher construction.** Daniel J. Bernstein, “ChaCha, a variant of Salsa20,” author manuscript, 28 January 2008. [Official source (no DOI)](https://cr.yp.to/chacha/chacha-20080128.pdf). Stream-cipher construction: The construction manuscript motivates ChaCha’s changes to Salsa20 and describes its quarter-round and full-round structure.
- **ChaCha20 encryption and vectors, Challenge.** Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018. [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439). ChaCha20 encryption and vectors: The IETF specification defines the state, block function, encryption operation, test vectors and nonce-uniqueness requirement used by this exhibit. Challenge: The RFC encrypts by XORing the message with a keystream, and it says that a nonce must never repeat with the same key. Together, these explain why zero bytes encrypted under a reused nonce show the keystream.
- **Nonce-reuse attack demo.** Joshua Mason, Kathryn Watkins, Jason M. Eisner and Adam Stubblefield, “A Natural Language Approach to Automated Cryptanalysis of Two-time Pads,” Proceedings of the 13th ACM Conference on Computer and Communications Security (CCS), 2006, pp. 235–244. [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435). Nonce-reuse attack demo: Where this exhibit’s crib-drag needs a guess of one message, the paper recovers messages encrypted under the same keystream automatically, from a statistical language model and the type of each message alone.
- **Challenge.** Mathy Vanhoef and Frank Piessens, “Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2,” Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (CCS), 2017, pp. 1313–1328. [doi:10.1145/3133956.3134027](https://doi.org/10.1145/3133956.3134027). Challenge: The WPA2 Wi-Fi handshake can be tricked into reinstalling a key already in use, which resets its transmit nonce so that packets can be replayed and decrypted; it is the reused nonce of the Challenge, forced in a deployed protocol.
- **Implementation attack boundaries.** Alexandre Adomnicai, Jacques J. A. Fournier and Laurent Masson, “Bricklayer Attack: A Side-Channel Analysis on the ChaCha Quarter Round,” Lecture Notes in Computer Science, 2017, pp. 65–84. [doi:10.1007/978-3-319-71667-1_4](https://doi.org/10.1007/978-3-319-71667-1_4). Implementation attack boundaries: The physical side-channel study is the reason the ARX explanation stops short of claiming end-to-end side-channel resistance.
- **Implementation attack boundaries.** S.V. Dilip Kumar, Sikhar Patranabis, Jakub Breier, Debdeep Mukhopadhyay, Shivam Bhasin, Anupam Chattopadhyay and Anubhab Baksi, “A Practical Fault Attack on ARX-Like Ciphers with a Case Study on ChaCha20,” 2017 Workshop on Fault Diagnosis and Tolerance in Cryptography (FDTC), 2017, pp. 33–40. [doi:10.1109/fdtc.2017.14](https://doi.org/10.1109/fdtc.2017.14). Implementation attack boundaries: The fault model and experiments show that implementation attacks must be scoped separately from ordinary full-round cryptanalysis.
- **Reduced-round research trace.** Jean-Philippe Aumasson, Simon Fischer, Shahram Khazaei, Willi Meier and Christian Rechberger, “New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba,” Fast Software Encryption, Lecture Notes in Computer Science, 2008, pp. 470–488. [doi:10.1007/978-3-540-71039-4_30](https://doi.org/10.1007/978-3-540-71039-4_30). Reduced-round research trace: Published in 2008, the year of the ChaCha manuscript, this analysis of Salsa, ChaCha and Rumba is an early step in the cryptanalysis of ChaCha that the trace’s 2025 paper improves.
- **Reduced-round research trace.** Antonio Flórez-Gutiérrez and Yosuke Todo, “Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing,” Lecture Notes in Computer Science, 2025, pp. 427–457. [doi:10.1007/978-3-031-91107-1_15](https://doi.org/10.1007/978-3-031-91107-1_15). Reduced-round research trace: The paper’s reduced-round differential-linear results and cost estimates are the subject of the research trace; they are not a break of full ChaCha20.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [OTP Vault](https://systemslibrarian.github.io/crypto-lab-otp-vault/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Poly1305 MAC](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)

<!-- END GENERATED RELATED DEMOS -->
