def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    # TODO: use oracle.encrypt(message: bytes) to recover the message.
    _ = oracle.encrypt(bytes(1))
    return bytes(len(ciphertext))
