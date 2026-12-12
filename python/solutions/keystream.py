from labkit.helpers import xor


def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    chosen = oracle.encrypt(bytes(len(ciphertext)))
    keystream = bytes.fromhex(chosen["ciphertext"])
    return xor(ciphertext, keystream)
