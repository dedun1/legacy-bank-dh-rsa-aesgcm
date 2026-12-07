import os
import sys

import aes_gcm
import dh
import rsa_pki

# (key, nonce, plaintext, aad, expected ciphertext + tag, where it is published)
GCM_VECTORS = [
    ("00" * 32, "00" * 12, "", "", "530f8afbc74536b9a963b4f1c4cb738b",
     "GCM spec (McGrew and Viega), test case 13"),
    ("00" * 32, "00" * 12, "00" * 16, "", "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
     "GCM spec (McGrew and Viega), test case 14"),
    ("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838"
     "c5f61e6393ba7a0abcc9f662" + "76fc6ece0f4e1768cddf8853bb2d551b",
     "GCM spec (McGrew and Viega), test case 16"),
]


def test_aes():  # FIPS 197, Appendix C.3: AES-256 known answer
    key = bytes(range(32))
    out = aes_gcm.aes_encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"), aes_gcm.expand_key(key))
    assert out.hex() == "8ea2b7ca516745bfeafc49904b496089", "AES-256 failed"
    print("OK  AES-256 block 00112233...eeff -> 8ea2b7ca...6089   (FIPS 197, Appendix C.3)")

def test_gcm():
    for key, nonce, plain, aad, expected, source in GCM_VECTORS:
        k, n, pl, a = (bytes.fromhex(x) for x in (key, nonce, plain, aad))
        sealed = aes_gcm.gcm_encrypt(k, n, pl, a)
        assert sealed.hex() == expected, f"GCM failed: {source}"
        assert aes_gcm.gcm_decrypt(k, n, sealed, a) == pl
        print(f"OK  AES-256-GCM tag {expected[-32:]}   ({source})")
    k, n = os.urandom(32), os.urandom(12)
    sealed = bytearray(aes_gcm.gcm_encrypt(k, n, b"50709921 | 2599", b"seq=1"))
    for change in ("ciphertext", "tag", "aad"):
        data, aad = bytearray(sealed), b"seq=1"
        if change == "ciphertext":
            data[0] ^= 1
        elif change == "tag":
            data[-1] ^= 1
        else:
            aad = b"seq=2"
        try:
            aes_gcm.gcm_decrypt(k, n, bytes(data), aad)
            raise AssertionError(f"changed {change} was accepted")
        except ValueError:
            pass
    print("OK  GCM rejects a changed ciphertext, a changed tag and a changed sequence number")

def test_rsa():
    assert rsa_pki.is_probable_prime(2**127 - 1) and not rsa_pki.is_probable_prime(561)  # 561 fools Fermat
    public, private = rsa_pki.generate_keypair()
    message = b'{"account":"50709921","amount":"2599"}'
    signature = rsa_pki.sign(message, private)
    assert rsa_pki.verify(message, signature, public)
    assert not rsa_pki.verify(message.replace(b"2599", b"9999"), signature, public)
    other_public, _ = rsa_pki.generate_keypair()
    assert not rsa_pki.verify(message, signature, other_public)
    print(f"OK  RSA-{public['n'].bit_length()} signature valid; changed amount and wrong key both rejected")

def test_dh():
    q = (dh.P - 1) // 2
    assert rsa_pki.is_probable_prime(dh.P) and rsa_pki.is_probable_prime(q)
    a, A = dh.make_keypair()
    b, B = dh.make_keypair()
    assert dh.shared_secret(B, a) == dh.shared_secret(A, b)
    for bad in (0, 1, dh.P - 1, dh.P):
        try:
            dh.shared_secret(bad, a)
            raise AssertionError("bad DH value accepted")
        except ValueError:
            pass
    print("OK  DH group 14: p and (p-1)/2 are prime, both sides get the same secret, values 0, 1, p-1, p rejected")

def test_pki():
    ca = rsa_pki.load("ca_cert.json")
    server, client = rsa_pki.load("server_cert.json"), rsa_pki.load("client_cert.json")
    rsa_pki.check_certificate(server, ca, "server")
    rsa_pki.check_certificate(client, ca, "client")
    fake = dict(server, subject="Fake Mainframe")
    for cert, role in ((fake, "server"), (client, "server")):
        try:
            rsa_pki.check_certificate(cert, ca, role)
            raise AssertionError("bad certificate accepted")
        except ValueError:
            pass
    print("OK  PKI: both certificates verify with the CA key; a renamed one and a wrong role are rejected")

def run_tests():
    test_aes()
    test_gcm()
    test_rsa()
    test_dh()
    test_pki()
    print("All Milestone 3 tests passed (no cryptography library used).")


def square_multiply(base, exp, mod):  # the hand method: read the exponent bits left to right
    result, rows = 1, []
    for bit in bin(exp)[2:]:
        squared = result * result % mod
        result = squared * base % mod if bit == "1" else squared
        rows.append(f"    bit {bit}: square -> {squared:>4}" + (f",  x {base} -> {result:>4}" if bit == "1" else ""))
    return result, rows

def run_appendix():
    p, g, a, b = 23, 5, 6, 15
    A, rows_a = square_multiply(g, a, p)
    B, rows_b = square_multiply(g, b, p)
    s_alice, rows_sa = square_multiply(B, a, p)
    s_bob, rows_sb = square_multiply(A, b, p)
    print("Appendix A: Diffie-Hellman with p = 23, g = 5, a = 6, b = 15")
    print(f"  (1) Alice's public key  A = g^a mod p = 5^6 mod 23 = {A}   (6 = {a:b} in binary)", *rows_a, sep="\n")
    print(f"  (2) Bob's public key    B = g^b mod p = 5^15 mod 23 = {B}   (15 = {b:b})", *rows_b, sep="\n")
    print(f"  (3) Alice's secret      s = B^a mod p = {B}^6 mod 23 = {s_alice}", *rows_sa, sep="\n")
    print(f"  (4) Bob's secret        s = A^b mod p = {A}^15 mod 23 = {s_bob}", *rows_sb, sep="\n")
    print(f"  (5) Match: {s_alice} = {s_bob}  {'yes' if s_alice == s_bob else 'NO'}\n")

    e, d, n, h = 17, 2753, 3233, 123
    s, rows_s = square_multiply(h, d, n)
    v, rows_v = square_multiply(s, e, n)
    print("Appendix B: RSA signature with e = 17, d = 2753, n = 3233, H(m) = 123")
    print(f"  Key check: n = 61 x 53 = {61 * 53}, phi = 60 x 52 = {60 * 52}, e x d mod phi = {e * d % (60 * 52)}")
    print(f"  Sign:   s = H(m)^d mod n = 123^2753 mod 3233 = {s}   (2753 = {d:b})", *rows_s, sep="\n")
    print(f"  Verify: s^e mod n = {s}^17 mod 3233 = {v}   (17 = {e:b})", *rows_v, sep="\n")
    print(f"  {v} = H(m) = {h}: signature {'valid' if v == h else 'NOT valid'}")
    tampered, _ = square_multiply((s + 1) % n, e, n)
    print(f"  A changed signature {(s + 1) % n} gives {tampered}, not 123: rejected")


if __name__ == "__main__":
    if "--appendix" in sys.argv:
        run_appendix()
    elif "--tests" in sys.argv:
        run_tests()
    else:
        run_tests()
        print()
        run_appendix()
