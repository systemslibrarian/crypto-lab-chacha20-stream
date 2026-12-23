def recover(oracle) -> bytes:
    # target(None) gives the secret message in encrypted form:
    # {"nonce": hex text, "ciphertext": hex text}
    target = oracle.target(None)
    ciphertext = bytes.fromhex(target["ciphertext"])
    print("secret message:", len(ciphertext), "bytes, nonce", target["nonce"])

    # encrypt(message) encrypts bytes that you choose (1 to 64 bytes,
    # at most 4 calls) and gives back the same kind of dict.
    reply = oracle.encrypt(b"hello")
    print("b'hello' encrypted:", reply["ciphertext"], "nonce", reply["nonce"])

    # TODO: choose what to encrypt, and use the reply to find the secret message.
    return bytes(len(ciphertext))
