def recover(oracle) -> bytes:
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    # Zero bytes XOR keystream = keystream: the reply is the keystream itself.
    chosen = oracle.encrypt(bytes(len(ciphertext)))
    keystream = bytes.fromhex(chosen["ciphertext"])
    # (message XOR keystream) XOR keystream = message.
    return xor(ciphertext, keystream)
