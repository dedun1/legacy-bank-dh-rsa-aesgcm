import hashlib
import hmac
import secrets

P = int(  # RFC 3526 group 14: a 2048-bit safe prime (p = 2q + 1, q also prime)
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
G = 2  # generator for group 14
NUM_BYTES = 256  # 2048 bits written as bytes


def make_keypair():  # ephemeral: a brand new private number for every session
    private = secrets.randbelow(P - 3) + 2  # random a with 2 <= a <= p - 2
    public = pow(G, private, P)  # A = g^a mod p, safe to send
    return private, public

def check_public(value):  # reject 0, 1, p-1 and anything out of range (small-subgroup tricks)
    if not 2 <= value <= P - 2:
        raise ValueError("bad Diffie-Hellman public value")
    return value

def shared_secret(their_public, my_private):  # s = B^a mod p = A^b mod p
    return pow(check_public(their_public), my_private, P)

def to_bytes(number):  # big number -> 256 bytes
    return number.to_bytes(NUM_BYTES, "big")

def derive_key(secret, salt, info=b"legacy bank session key"):  # HKDF-SHA256 (RFC 5869) -> 32-byte AES key
    prk = hmac.new(salt, to_bytes(secret), hashlib.sha256).digest()  # extract: squeeze the secret
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()  # expand: one 32-byte block

def fingerprint(data):  # short label to show on screen, never the key itself
    return hashlib.sha256(data).hexdigest()[:16].upper()


if __name__ == "__main__":  # quick self test: python dh.py
    a, A = make_keypair()
    b, B = make_keypair()
    print("Alice and Bob agree:", shared_secret(B, a) == shared_secret(A, b))
    print("Small example (Appendix A): A =", pow(5, 6, 23), " B =", pow(5, 15, 23),
          " secret =", pow(pow(5, 15, 23), 6, 23), "=", pow(pow(5, 6, 23), 15, 23))
