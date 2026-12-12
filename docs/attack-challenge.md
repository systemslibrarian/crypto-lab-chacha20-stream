# Challenge: recover a message after nonce reuse

Worksheet for instructors and students. The **Challenge** is the final exhibit
on the live page. It runs Python in the shared Crypto Lab worker, pinned to
runner commit `b70969fc88ded0ca8c983a9d1874f720072fbbd8` and Pyodide
314.0.8. The downloadable `python/` kit mirrors the same experiment.

## The game contract

```python
def recover(oracle) -> bytes:
    ...
```

- `oracle.target(None)` returns the target's 12-byte nonce and ciphertext as
  hexadecimal strings.
- `oracle.encrypt(message: bytes)` accepts one to 64 bytes and returns its nonce
  and ciphertext as hexadecimal strings. There are at most four calls.
- Return the exact secret-message bytes. A string, empty bytes, more than 64
  bytes, an invalid call, an exception, an unfinished query or a timeout fails
  closed.

Each trial samples a fresh 32-byte key, 12-byte target nonce and secret message
of five independently selected words. The repeated-nonce mode uses the target
nonce for chosen plaintexts. The control uses a fresh nonce for every chosen
plaintext. A new Run samples fresh trials and receives a new run identifier.

## Predictions, derived before the code

| Program | Mode | Predicted exact recovery |
|---|---|---|
| Encrypt zero bytes and XOR that ciphertext with the target | Repeated nonce | Exactly 1: the chosen ciphertext is the target keystream |
| The same program | Fresh-nonce control | At most 2^−232 per trial in the independent-keystream model because every generated message is at least 29 bytes |

The displayed statistic is exact-recovery success with a Wilson 95% interval.
It is not a distinguishing advantage and does not assert a break of full-round
ChaCha20. The repeated-nonce result is a misuse attack on this stated
chosen-plaintext game.

## Independent fixtures and checks

`python/fixtures/vectors.json` pins the RFC 8439 encryption vector whose input
spans more than one 64-byte block. The browser implementation and independent
Python kit both reproduce it. Unit and browser tests also prove that:

- the target uses the sampled key and nonce;
- repeated mode uses the target nonce and control mode draws a new one;
- the four-call and 64-byte limits fail closed;
- only exact bytes win, with no secret included in exported results;
- source edits retire results, no-op events do not, deliberate reruns get fresh
  identifiers and duplicate active submissions are ignored;
- runtime-load failure, Python exception, wrong return type, timeout and an
  oversized share link each identify their actual cause; and
- a timeout terminates its worker and a later Run succeeds in a clean worker.

## Further reading

- **Stream-cipher construction:** Daniel J. Bernstein, “ChaCha, a variant of Salsa20,” author manuscript, 28 January 2008 — [official source](https://cr.yp.to/chacha/chacha-20080128.pdf) (no DOI).
- **ChaCha20 encryption, vectors and Challenge:** Y. Nir and A. Langley, “ChaCha20 and Poly1305 for IETF Protocols,” RFC 8439, 2018 — [doi:10.17487/rfc8439](https://doi.org/10.17487/rfc8439).
- **Implementation attack boundaries:** Alexandre Adomnicai, Jacques J. A. Fournier and Laurent Masson, “Bricklayer Attack: A Side-Channel Analysis on the ChaCha Quarter Round,” Lecture Notes in Computer Science, 2017, pp. 65–84 — [doi:10.1007/978-3-319-71667-1_4](https://doi.org/10.1007/978-3-319-71667-1_4).
- **Implementation attack boundaries:** S.V. Dilip Kumar, Sikhar Patranabis, Jakub Breier, Debdeep Mukhopadhyay, Shivam Bhasin, Anupam Chattopadhyay and Anubhab Baksi, “A Practical Fault Attack on ARX-Like Ciphers with a Case Study on ChaCha20,” 2017 Workshop on Fault Diagnosis and Tolerance in Cryptography (FDTC), 2017, pp. 33–40 — [doi:10.1109/fdtc.2017.14](https://doi.org/10.1109/fdtc.2017.14).
- **Reduced-round research trace:** Antonio Flórez-Gutiérrez and Yosuke Todo, “Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing,” Lecture Notes in Computer Science, 2025, pp. 427–457 — [doi:10.1007/978-3-031-91107-1_15](https://doi.org/10.1007/978-3-031-91107-1_15).
