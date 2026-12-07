import secrets
import sys

import aes_gcm

REPEATS = 3  # the first text goes into the message 3 times, like the ECB demo in Milestone 2


def ask(prompt):
    value = input(prompt)
    if not sys.stdin.isatty():
        print(value)  # typed input came from a file: show it on screen
    return value

def ask_block(prompt):  # one AES block: 1 to 16 characters, filled up to 16 with spaces
    while True:
        text = ask(prompt)
        if text.strip().lower() == "q":
            return None
        if 1 <= len(text) <= 16 and text.isascii():
            return text.ljust(16).encode()
        print("Type 1 to 16 normal characters (one AES block).")

def show_blocks(title, sealed):  # ciphertext in 16-byte blocks, then the tag
    body, tag = sealed[:-16], sealed[-16:]
    print(title)
    for i in range(0, len(body), 16):
        print(f"  block {i // 16 + 1}  {body[i:i + 16].hex().upper()}")
    print(f"  tag      {tag.hex().upper()}")


def show(first, second):
    key = secrets.token_bytes(32)  # a fresh AES-256 key, like a new DH session
    message = first * REPEATS + second
    print(f"Message: {message.decode()!r} ({len(message)} bytes, {len(message) // 16} AES blocks)")

    # 1. Same blocks inside one message: different ciphertext (each block uses a different counter)
    one = aes_gcm.gcm_encrypt(key, (1).to_bytes(12, "big"), message)
    show_blocks("\n1. Encrypted once (nonce 1):", one)
    body = [one[i:i + 16] for i in range(0, len(message), 16)]
    print(f"  Blocks 1 to {REPEATS} hold the same text but give "
          f"{len(set(body[:REPEATS]))} different ciphertexts. ECB gave 1.")

    # 2. Same message again: new nonce, completely different output
    two = aes_gcm.gcm_encrypt(key, (2).to_bytes(12, "big"), message)
    show_blocks("\n2. The same message again (nonce 2):", two)
    print(f"  Same as the first time? {'yes' if one == two else 'no'}. A repeated transaction is not visible.")

    # 3. Change one bit on the way: the tag check fails, nothing is decrypted
    changed = bytearray(one)
    changed[0] ^= 0x01
    print("\n3. An attacker flips one bit of block 1 and sends it on.")
    try:
        aes_gcm.gcm_decrypt(key, (1).to_bytes(12, "big"), bytes(changed))
        print("  Accepted (this should never happen).")
    except ValueError as error:
        print(f"  Mainframe: {error}. Nothing was decrypted.")
    print(f"  The real message still decrypts: {aes_gcm.gcm_decrypt(key, (1).to_bytes(12, 'big'), one)[:16]!r}...")


def main():
    print("AES-256-GCM demo: the ECB problem from Milestone 2 is gone. Type q to quit.")
    while True:
        print()
        first = ask_block(f"First text, will be sent {REPEATS} times (up to 16 characters): ")
        if first is None:
            break
        second = ask_block("Second text, will be sent once (up to 16 characters): ")
        if second is None:
            break
        print()
        show(first, second)


if __name__ == "__main__":
    try:
        main()
    except EOFError:  # input ran out (for example a file of test inputs)
        pass
