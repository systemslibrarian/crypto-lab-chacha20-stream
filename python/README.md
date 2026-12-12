# ChaCha20 Stream Python kit

Run the starter or solution against the same recovery contract as the browser:

```bash
python3 run_game.py starters/recover.py --mode reused --trials 50
python3 run_game.py solutions/keystream.py --mode fresh --trials 50
python3 -m unittest discover -s tests -v
```

`recover(oracle) -> bytes` must return the exact sampled message. `target(None)`
returns the target nonce and ciphertext as hexadecimal strings.
`encrypt(message: bytes)` accepts one to 64 bytes, at most four times, and
returns its nonce and ciphertext as hexadecimal strings.

Each trial samples a fresh 32-byte key, target nonce and five-word message. In
`reused` mode, chosen plaintexts use the target nonce. In `fresh` mode, each
chosen plaintext gets a new nonce. The kit has no third-party dependencies and
checks its independent ChaCha20 implementation against the multi-block RFC 8439
encryption vector in `fixtures/vectors.json`.

The helpers in scope are `hex`, the built-in `bytes`, `xor`, `blocks`, `concat`,
`equal` and `complement`. Do not use this teaching harness as production
cryptographic code.
