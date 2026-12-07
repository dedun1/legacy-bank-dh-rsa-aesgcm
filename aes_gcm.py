SBOX = [  # AES S-box (FIPS 197, Figure 7): byte in -> byte out, the only non-linear step
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]  # round constants for the key expansion

KEY_SIZE = 32    # AES-256: 32-byte key
ROUNDS = 14      # AES-256 runs 14 rounds
BLOCK = 16       # AES block = 16 bytes = 128 bits
NONCE_SIZE = 12  # GCM nonce (IV) = 12 bytes = 96 bits
TAG_SIZE = 16    # GCM tag = 16 bytes = 128 bits


# ---------- AES-256 block cipher (FIPS 197): 16 bytes in, 16 bytes out ----------

def xtime(a):  # multiply by 2 in GF(2^8): shift left, if a bit falls off XOR 0x1b
    a <<= 1
    return (a ^ 0x11b) if a & 0x100 else a

def expand_key(key):  # 32-byte key -> 15 round keys of 16 bytes (one before round 1, one per round)
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]  # 8 words of 4 bytes
    for i in range(8, 4 * (ROUNDS + 1)):  # make 60 words in total
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]  # RotWord: rotate 1 byte left
            temp = [SBOX[b] for b in temp]  # SubWord: S-box each byte
            temp[0] ^= RCON[i // 8 - 1]  # add the round constant
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]  # extra SubWord, only in AES-256
        words.append([a ^ b for a, b in zip(words[i - 8], temp)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(ROUNDS + 1)]

def add_round_key(state, round_key):  # XOR the state with the round key
    return [s ^ k for s, k in zip(state, round_key)]

def sub_bytes(state):  # every byte through the S-box (confusion)
    return [SBOX[b] for b in state]

def shift_rows(state):  # row r moves r places left (diffusion across columns)
    return [state[(i + 4 * (i % 4)) % 16] for i in range(16)]

def mix_columns(state):  # each column times a fixed matrix in GF(2^8) (diffusion inside a column)
    out = []
    for c in range(4):
        a = state[c * 4:c * 4 + 4]
        total = a[0] ^ a[1] ^ a[2] ^ a[3]
        out += [a[i] ^ total ^ xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
    return out

def aes_encrypt_block(block, round_keys):  # 16 bytes -> 16 bytes
    state = add_round_key(list(block), round_keys[0])  # round 0: just add the first key
    for r in range(1, ROUNDS):  # rounds 1 to 13: all four steps
        state = add_round_key(mix_columns(shift_rows(sub_bytes(state))), round_keys[r])
    state = add_round_key(shift_rows(sub_bytes(state)), round_keys[ROUNDS])  # round 14: no MixColumns
    return bytes(state)


# ---------- GCM mode (NIST SP 800-38D): counter-mode encryption + GHASH tag ----------

def gf_mult(x, y):  # multiply two 128-bit numbers in GF(2^128), the GCM way
    z, v = 0, y
    for i in range(127, -1, -1):  # go through the bits of x, leftmost first
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1  # shift right, reduce
    return z

def ghash(h, aad, ciphertext):  # mixes AAD, ciphertext and their lengths into one 16-byte value
    def blocks(data):  # pad with zeros to a multiple of 16, then cut into 16-byte blocks
        data += bytes(-len(data) % BLOCK)
        return [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = 0
    for b in blocks(aad) + blocks(ciphertext) + [lengths]:
        y = gf_mult(y ^ int.from_bytes(b, "big"), h)  # Y = (Y xor block) x H
    return y.to_bytes(BLOCK, "big")

def counter_block(nonce, counter):  # 12-byte nonce + 4-byte counter = 16 bytes
    return nonce + counter.to_bytes(4, "big")

def ctr_xor(round_keys, nonce, data):  # encrypt counters 2, 3, 4 ... and XOR with the data
    out = bytearray()
    for n, i in enumerate(range(0, len(data), BLOCK), start=2):
        keystream = aes_encrypt_block(counter_block(nonce, n), round_keys)
        out += bytes(a ^ b for a, b in zip(data[i:i + BLOCK], keystream))
    return bytes(out)

def make_tag(round_keys, nonce, aad, ciphertext):  # tag = E(K, counter 1) xor GHASH
    h = int.from_bytes(aes_encrypt_block(bytes(BLOCK), round_keys), "big")  # H = E(K, 0^128)
    s = ghash(h, aad, ciphertext)
    first = aes_encrypt_block(counter_block(nonce, 1), round_keys)
    return bytes(a ^ b for a, b in zip(s, first))

def same_bytes(a, b):  # compare without stopping early, so timing leaks nothing
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

def gcm_encrypt(key, nonce, plaintext, aad=b""):  # returns ciphertext + 16-byte tag
    if len(nonce) != NONCE_SIZE:
        raise ValueError("GCM nonce must be 12 bytes")
    round_keys = expand_key(key)
    ciphertext = ctr_xor(round_keys, nonce, plaintext)  # 1. encrypt (no padding needed)
    return ciphertext + make_tag(round_keys, nonce, aad, ciphertext)  # 2. add the tag

def gcm_decrypt(key, nonce, data, aad=b""):  # checks the tag FIRST, then decrypts
    if len(nonce) != NONCE_SIZE or len(data) < TAG_SIZE:
        raise ValueError("bad nonce or message too short")
    round_keys = expand_key(key)
    ciphertext, tag = data[:-TAG_SIZE], data[-TAG_SIZE:]
    if not same_bytes(tag, make_tag(round_keys, nonce, aad, ciphertext)):
        raise ValueError("authentication failed: message was changed")  # nothing is decrypted
    return ctr_xor(round_keys, nonce, ciphertext)


if __name__ == "__main__":  # quick self test: python aes_gcm.py (FIPS 197, Appendix C.3)
    key = bytes(range(32))
    out = aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"), expand_key(key))
    print("AES-256 test block:", out.hex(), "| expected 8ea2b7ca516745bfeafc49904b496089")
