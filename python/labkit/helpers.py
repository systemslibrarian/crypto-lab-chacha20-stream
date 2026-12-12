"""Helpers shared with the browser Challenge."""

import hmac


def hex(data):
    """Return lowercase hexadecimal for a bytes-like value."""
    return bytes(data).hex()


def xor(left, right):
    """XOR two equal-length bytes-like values."""
    a, b = bytes(left), bytes(right)
    if len(a) != len(b):
        raise ValueError("xor inputs must have the same length")
    return bytes(x ^ y for x, y in zip(a, b))


def blocks(data, width):
    """Split bytes into consecutive chunks of width bytes."""
    raw = bytes(data)
    if width < 1:
        raise ValueError("block width must be positive")
    return [raw[offset:offset + width] for offset in range(0, len(raw), width)]


def concat(*parts):
    """Concatenate bytes-like values."""
    return b"".join(bytes(part) for part in parts)


def equal(left, right):
    """Compare bytes without an early-exit content check."""
    return hmac.compare_digest(bytes(left), bytes(right))


def complement(data):
    """Flip every bit of a bytes-like value."""
    return bytes(value ^ 0xFF for value in bytes(data))


__all__ = ["hex", "xor", "blocks", "concat", "equal", "complement"]
