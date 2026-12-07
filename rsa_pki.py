import datetime
import hashlib
import json
import os
import secrets

E = 65537  # public exponent used by almost every RSA key
KEY_BITS = 2048  # RSA modulus size (n = p x q)
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")  # says "this is SHA-256" (PKCS#1 v1.5)
PKI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pki")


# ---------- RSA keys: find two big primes, n = p x q, d = e^-1 mod phi ----------

def is_probable_prime(n, rounds=40):  # Miller-Rabin test: a liar survives 40 rounds with chance < 2^-80
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:  # write n - 1 = d x 2^s
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # found a witness: n is not prime
    return True

def random_prime(bits):  # random odd number with the top bits set, until one is prime
    while True:
        candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if candidate % E != 1 and is_probable_prime(candidate):
            return candidate

def generate_keypair(bits=KEY_BITS):  # returns (public key, private key)
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        if p != q and (p * q).bit_length() == bits:
            break
    phi = (p - 1) * (q - 1)
    d = pow(E, -1, phi)  # private exponent: e x d = 1 (mod phi)
    return {"n": p * q, "e": E}, {"n": p * q, "d": d}


# ---------- RSA signatures (PKCS#1 v1.5 with SHA-256) ----------

def encode_hash(message, size):  # 00 01 FF ... FF 00 | DigestInfo | SHA-256(message)
    digest = DIGEST_INFO + hashlib.sha256(message).digest()
    return b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest

def sign(message, private):  # s = m^d mod n, only the private key can do this
    size = (private["n"].bit_length() + 7) // 8
    m = int.from_bytes(encode_hash(message, size), "big")
    return pow(m, private["d"], private["n"]).to_bytes(size, "big")

def verify(message, signature, public):  # m = s^e mod n must equal the hash we compute ourselves
    size = (public["n"].bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != size or s >= public["n"]:
        return False
    return pow(s, public["e"], public["n"]).to_bytes(size, "big") == encode_hash(message, size)

def key_id(public):  # short fingerprint of a public key, for printing
    return hashlib.sha256(public["n"].to_bytes(256, "big")).hexdigest()[:16].upper()


# ---------- PKI: a certificate = name + public key, signed by the CA ----------

def cert_body(cert):  # the exact bytes the CA signs: every field except the signature
    fields = {k: v for k, v in cert.items() if k != "signature"}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()

def make_certificate(subject, role, public, issuer, issuer_private, days=365):
    today = datetime.date.today()
    cert = {"subject": subject, "role": role, "issuer": issuer,
            "valid_from": today.isoformat(), "valid_to": (today + datetime.timedelta(days=days)).isoformat(),
            "public_key": {"n": format(public["n"], "x"), "e": public["e"]}}
    cert["signature"] = sign(cert_body(cert), issuer_private).hex()  # the CA vouches for this name + key
    return cert

def cert_public_key(cert):
    return {"n": int(cert["public_key"]["n"], 16), "e": cert["public_key"]["e"]}

def check_certificate(cert, ca_cert, role):  # raises ValueError with the reason, returns the public key
    if cert.get("issuer") != ca_cert["subject"]:
        raise ValueError("certificate not issued by our CA")
    if not verify(cert_body(cert), bytes.fromhex(cert["signature"]), cert_public_key(ca_cert)):
        raise ValueError("CA signature on the certificate is not valid")
    today = datetime.date.today().isoformat()
    if not cert["valid_from"] <= today <= cert["valid_to"]:
        raise ValueError("certificate has expired")
    if cert.get("role") != role:
        raise ValueError(f"certificate is for a {cert.get('role')}, not a {role}")
    return cert_public_key(cert)


# ---------- files in pki/ ----------

def save(name, data):
    with open(os.path.join(PKI_DIR, name), "w") as f:
        json.dump(data, f, indent=1)

def load(name):
    with open(os.path.join(PKI_DIR, name)) as f:
        data = json.load(f)
    return {k: int(v, 16) if k in ("n", "d") else v for k, v in data.items()} if "d" in data else data

def save_private(name, private):
    save(name, {"n": format(private["n"], "x"), "d": format(private["d"], "x")})

def build_pki():  # run once: CA, then the mainframe and the app get certificates from it
    os.makedirs(PKI_DIR, exist_ok=True)
    ca_name = "Legacy Bank Root CA"
    ca_pub, ca_priv = generate_keypair()
    ca_cert = make_certificate(ca_name, "ca", ca_pub, ca_name, ca_priv, days=3650)  # self-signed root
    save("ca_cert.json", ca_cert)
    save_private("ca_private.json", ca_priv)  # in real life this stays offline, never on a server
    for name, role, subject in (("server", "server", "Legacy Bank Mainframe"),
                                ("client", "client", "Legacy Bank Mobile App")):
        pub, priv = generate_keypair()
        save(f"{name}_cert.json", make_certificate(subject, role, pub, ca_name, ca_priv))
        save_private(f"{name}_private.json", priv)
        print(f"{subject}: RSA-{KEY_BITS} key {key_id(pub)}, certificate signed by {ca_name}")
    print(f"CA {ca_name}: RSA-{KEY_BITS} key {key_id(ca_pub)}")
    print(f"Saved in {PKI_DIR}")


if __name__ == "__main__":  # python rsa_pki.py  -> creates the pki folder
    build_pki()
