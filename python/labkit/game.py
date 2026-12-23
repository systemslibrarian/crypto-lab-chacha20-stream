"""The kit's copy of the page's game: the same rules, limits, refusals and results.

run_game.py keeps every game in its own process; your program only gets an
oracle with the two methods target and encrypt.
"""

import secrets

from .words import WORDS

ENCRYPT_LIMIT = 4
MAX_CHOSEN_BYTES = 64
MASK32 = 0xFFFFFFFF
MODES = ("reused", "fresh")

# The texts a student sees. The page uses exactly the same ones (see fixtures/messages.json).
TARGET_ARGUMENT = "Call target(None), with None as its only argument."
NOT_BYTES = "encrypt expects one bytes value, for example oracle.encrypt(bytes(8))."
LENGTH = f"A message to encrypt must have 1 to {MAX_CHOSEN_BYTES} bytes."
LIMIT = f"This game encrypts at most {ENCRYPT_LIMIT} messages."
ANSWER_TYPE = "Return the secret message as bytes."
ANSWER_LENGTH = f"Return the secret message as 1 to {MAX_CHOSEN_BYTES} bytes."
CLOSED = "This game is already closed."
WON = ("Secret message recovered exactly", "Your bytes are exactly the secret five-word message.")
LOST = ("Not the secret message", "Your bytes are not exactly the secret five-word message.")


class GameError(Exception):
    """A broken rule. The game ends as an error, never as a win or a loss."""


class Outcome:
    """The result of one finished game, as the page shows it."""

    def __init__(self, won, title, detail, record):
        self.won = won
        self.title = title
        self.detail = detail
        self.record = record

    def __repr__(self):
        return f"Outcome(won={self.won!r}, title={self.title!r})"


def _rotl(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl(state[b] ^ state[c], 7)


def _words(raw):
    return [int.from_bytes(raw[offset:offset + 4], "little") for offset in range(0, len(raw), 4)]


def chacha20_block(key, nonce, counter):
    """Return one RFC 8439 ChaCha20 block."""
    key, nonce = bytes(key), bytes(nonce)
    if len(key) != 32 or len(nonce) != 12 or not 0 <= counter <= MASK32:
        raise ValueError("ChaCha20 requires a 32-byte key, 12-byte nonce and 32-bit counter")
    initial = _words(b"expand 32-byte k") + _words(key) + [counter] + _words(nonce)
    working = list(initial)
    for _ in range(10):
        for indices in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            _quarter(working, *indices)
    return b"".join(((working[index] + initial[index]) & MASK32).to_bytes(4, "little") for index in range(16))


def chacha20_xor(key, nonce, data, counter=0):
    """XOR data with the RFC 8439 ChaCha20 stream."""
    raw = bytes(data)
    blocks_needed = (len(raw) + 63) // 64
    if counter + blocks_needed > 1 << 32:
        raise ValueError("ChaCha20 counter would wrap")
    stream = b"".join(chacha20_block(key, nonce, counter + index) for index in range(blocks_needed))
    return bytes(value ^ stream[index] for index, value in enumerate(raw))


def fixture_cipher(case):
    return chacha20_xor(
        bytes.fromhex(case["keyHex"]),
        bytes.fromhex(case["nonceHex"]),
        bytes.fromhex(case["plaintextHex"]),
        case["counter"],
    ).hex()


class ReuseGame:
    """One game. The arguments after `mode` fix the random values, for tests only."""

    def __init__(self, mode="reused", key=None, target_nonce=None, word_indices=None, fresh_nonces=None):
        if mode not in MODES:
            raise GameError("Unknown construction.")
        self._mode = mode
        self._key = secrets.token_bytes(32) if key is None else bytes(key)
        self._target_nonce = secrets.token_bytes(12) if target_nonce is None else bytes(target_nonce)
        if len(self._key) != 32 or len(self._target_nonce) != 12:
            raise GameError("Fixture key or nonce has the wrong length.")
        if word_indices is None:
            word_indices = [secrets.randbelow(len(WORDS)) for _ in range(5)]
        if len(word_indices) != 5 or any(type(index) is not int or not 0 <= index < len(WORDS) for index in word_indices):
            raise GameError("Fixture word indices are invalid.")
        self._secret = " ".join(WORDS[index] for index in word_indices).encode("utf-8")
        self._target_ciphertext = chacha20_xor(self._key, self._target_nonce, self._secret)
        self._fresh_nonces = [] if fresh_nonces is None else [bytes(nonce) for nonce in fresh_nonces]
        self._encryptions = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED)

    def target(self, arg):
        self._open()
        if arg is not None:
            self._fail(GameError(TARGET_ARGUMENT))
        return {"nonce": self._target_nonce.hex(), "ciphertext": self._target_ciphertext.hex()}

    def encrypt(self, message):
        """The same checks in the same order as the page: type, length, then the call limit."""
        self._open()
        try:
            if type(message) is not bytes:
                raise GameError(NOT_BYTES)
            if not 1 <= len(message) <= MAX_CHOSEN_BYTES:
                raise GameError(LENGTH)
            if self._encryptions >= ENCRYPT_LIMIT:
                raise GameError(LIMIT)
            self._encryptions += 1
            if self._mode == "reused":
                nonce = self._target_nonce
            elif self._fresh_nonces:
                nonce = self._fresh_nonces.pop(0)
            else:
                nonce = secrets.token_bytes(12)
            if len(nonce) != 12:
                raise GameError("Fixture nonce has the wrong length.")
            return {"nonce": nonce.hex(), "ciphertext": chacha20_xor(self._key, nonce, message).hex()}
        except Exception as error:
            self._fail(error)

    def finish(self, answer):
        """Judge the answer: a win only for exactly the secret message bytes."""
        self._open()
        if type(answer) is not bytes:
            self._fail(GameError(ANSWER_TYPE))
        if not 1 <= len(answer) <= MAX_CHOSEN_BYTES:
            self._fail(GameError(ANSWER_LENGTH))
        self._closed = True
        won = len(answer) == len(self._secret) and answer == self._secret
        title, detail = WON if won else LOST
        record = {"construction": self._mode, "encryptions": self._encryptions, "length": len(self._secret)}
        return Outcome(won, title, detail, record)
