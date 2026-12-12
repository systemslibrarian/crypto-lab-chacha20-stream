"""Native mirror of the ChaCha20 Stream recovery games."""

import secrets

from .words import WORDS

ENCRYPT_LIMIT = 4
MAX_CHOSEN_BYTES = 64
MASK32 = 0xFFFFFFFF


class GameError(Exception):
    """A fail-closed contract violation."""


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
    def __init__(self, mode="reused", key=None, target_nonce=None, word_indices=None, fresh_nonces=None):
        if mode not in ("reused", "fresh"):
            raise GameError("Unknown construction.")
        self.mode = mode
        self.key = secrets.token_bytes(32) if key is None else bytes(key)
        self.target_nonce = secrets.token_bytes(12) if target_nonce is None else bytes(target_nonce)
        if len(self.key) != 32 or len(self.target_nonce) != 12:
            raise GameError("Fixture key or nonce has the wrong length.")
        if word_indices is None:
            word_indices = [secrets.randbelow(len(WORDS)) for _ in range(5)]
        if len(word_indices) != 5 or any(type(index) is not int or not 0 <= index < len(WORDS) for index in word_indices):
            raise GameError("Fixture word indices are invalid.")
        self.secret = " ".join(WORDS[index] for index in word_indices).encode("utf-8")
        self.target_ciphertext = chacha20_xor(self.key, self.target_nonce, self.secret)
        self.fresh_nonces = [] if fresh_nonces is None else [bytes(nonce) for nonce in fresh_nonces]
        self.encryptions = 0
        self.closed = False
        self.failure = None

    def _fail(self, error):
        if self.failure is None:
            self.failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self.failure

    def _open(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise GameError("This game is already closed.")

    def target(self, arg):
        self._open()
        if arg is not None:
            self._fail(GameError("Call target(None)."))
        return {"nonce": self.target_nonce.hex(), "ciphertext": self.target_ciphertext.hex()}

    def encrypt(self, message):
        self._open()
        try:
            if type(message) is not bytes or not 1 <= len(message) <= MAX_CHOSEN_BYTES:
                raise GameError("encrypt expects 1 to 64 bytes.")
            if self.encryptions >= ENCRYPT_LIMIT:
                raise GameError("This game encrypts at most 4 messages.")
            self.encryptions += 1
            if self.mode == "reused":
                nonce = self.target_nonce
            elif self.fresh_nonces:
                nonce = self.fresh_nonces.pop(0)
            else:
                nonce = secrets.token_bytes(12)
            if len(nonce) != 12:
                raise GameError("Fixture nonce has the wrong length.")
            return {"nonce": nonce.hex(), "ciphertext": chacha20_xor(self.key, nonce, message).hex()}
        except Exception as error:
            self._fail(error)

    def finish(self, answer):
        self._open()
        if type(answer) is not bytes:
            self._fail(GameError("Return the secret message as bytes."))
        if not 1 <= len(answer) <= MAX_CHOSEN_BYTES:
            self._fail(GameError("Return 1 to 64 secret-message bytes."))
        self.closed = True
        return answer == self.secret
