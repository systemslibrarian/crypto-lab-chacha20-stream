# ChaCha20 Stream: the Python kit

The same Challenge as on the page, on your own computer. You need Python 3.10 or
newer and nothing else.

## Start here

```bash
python3 run_game.py starters/recover.py                    # the starter: it loses
python3 run_game.py solutions/keystream.py --trials 200    # the worked solution
python3 run_game.py solutions/keystream.py --mode fresh    # the same program on the fixed version
python3 -m unittest discover -s tests                      # the kit's own tests
```

Copy `starters/recover.py`, write your attack where it says `# TODO`, and run
your file the same way. With 20 games or fewer, every game is listed.

## The game

Each game draws a new random 32-byte ChaCha20 key, a new 12-byte target nonce
and a new secret message. The secret message is five words from the fixed list
of 32 words in `labkit/words.py`, joined by single spaces, so it has 29 to 39
bytes. The sender encrypts it under the key and the target nonce.

Your program is `def recover(oracle) -> bytes:`. The oracle has two methods:

- `oracle.target(None)` returns a dict `{"nonce": ..., "ciphertext": ...}` with
  the target nonce and the encrypted secret message, both as hex text. You may
  call it as often as you need (all oracle calls together: at most 1,024 in one
  game).
- `oracle.encrypt(message)` encrypts bytes that you choose, with the same key,
  and returns the same kind of dict. Each message has 1 to 64 bytes, and you may
  call `encrypt` at most 4 times in one game.

Return the secret message as bytes. You win a game only if your bytes are
exactly the secret message.

There are two constructions (`--mode`):

- `reused` (the default): the sender uses the target nonce for every message
  you send. This is the page's "Reused nonce: the same key and nonce for every
  message".
- `fresh`: the sender draws a new random nonce for every message you send, as
  RFC 8439 requires. This is the page's "Fixed: a new random nonce for every
  message", the control.

## Rules, as on the page

- Your program runs in a separate Python process. It gets only the oracle with
  `target` and `encrypt`; the key, the nonces and the secret message stay in the
  process of `run_game.py`.
- One game may take at most 4 seconds, and at most 1,024 oracle calls.
- The first broken rule (a wrong argument, a fifth `encrypt`, a message of 0 or
  more than 64 bytes, a wrong return type, an error in your program) ends the
  game and the whole batch, even when your program catches the error. Such a
  game counts as an error, never as a win or a loss.
- `bytearray` works wherever `bytes` does. A list of numbers is not bytes.
- The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`
  are in scope, exactly as on the page (`labkit/helpers.py` is the page's copy).
  `hex("00ff")` turns hex text into bytes.

## What to expect

Predict first, then run. The worked solution wins every game with the reused
nonce, and in practice none with fresh nonces: there, it returns the secret only
if two keystreams from different nonces agree in 29 or more bytes, a chance of
at most 2^-232 per game. Even a program that knows the 32 words and only guesses
wins at most about 1 game in 3 million.

`run_game.py` prints the success rate and its Wilson 95% interval, the same
numbers as the page.

## What is in the kit

| File | What it is |
| --- | --- |
| `run_game.py` | plays the games and counts the wins |
| `oracle.py` | `create_game(mode)`: one fresh game |
| `labkit/game.py` | the game: rules, limits, texts, and a small ChaCha20 for this classroom game only |
| `labkit/words.py` | the 32 words |
| `labkit/helpers.py` | the helpers in scope for your program |
| `starters/recover.py` | the starter, the same as on the page |
| `solutions/keystream.py` | the worked solution, the same as on the page |
| `fixtures/vectors.json` | the RFC 8439 encryption test vector that the kit's ChaCha20 must reproduce |
| `fixtures/messages.json` | the texts a student sees, shared with the page |
| `tests/test_kit.py` | the kit's tests |

This kit is a teaching tool. Do not use its ChaCha20 code to protect real data.
