import json
import secrets
import socket
import sys

import aes_gcm
import dh
import protocol as p
import rsa_pki

APP, MAINFRAME = 1, 2  # direction numbers used in the GCM nonce


def handshake(conn, auth):  # ephemeral DH; the mainframe signs it with its RSA key
    hello = p.recv_json(conn)
    client_nonce, client_dh = bytes.fromhex(hello["nonce"]), int(hello["dh_public"], 16)
    client_key = None
    if auth:
        client_key = rsa_pki.check_certificate(hello["cert"], rsa_pki.load("ca_cert.json"), "client")
        print(f"App certificate: {hello['cert']['subject']}, issued by {hello['cert']['issuer']}: valid")
    server_nonce = secrets.token_bytes(32)
    private, public = dh.make_keypair()  # new private number, used for this session only
    reply = {"nonce": server_nonce.hex(), "dh_public": format(public, "x")}
    if auth:
        signed = p.transcript(client_nonce, server_nonce, client_dh, public)
        reply["signature"] = rsa_pki.sign(signed, rsa_pki.load("server_private.json")).hex()
        reply["cert"] = rsa_pki.load("server_cert.json")
        print("Signed both DH public values with the mainframe RSA key")
    p.send_json(conn, reply)
    key = dh.derive_key(dh.shared_secret(client_dh, private), client_nonce + server_nonce)
    del private  # the private number is thrown away: this gives forward secrecy
    print(f"DH public values: app {dh.fingerprint(dh.to_bytes(client_dh))}, "
          f"mainframe {dh.fingerprint(dh.to_bytes(public))}")
    print(f"Session key (HKDF-SHA256 of the DH secret): fingerprint {dh.fingerprint(key)}")
    return key, client_key


def handle(conn, addr, auth):
    print(f"\nApp connected ({addr[0]}:{addr[1]})")
    key, client_key = handshake(conn, auth)
    expected = 1
    while True:
        try:
            record = p.recv_json(conn)
        except ConnectionError:
            print("App disconnected")
            return
        seq, data = record["seq"], bytes.fromhex(record["data"])
        print(f"\nTransaction {seq} received: {len(data) - 16} bytes ciphertext + 16-byte tag")
        if seq != expected:
            print(f"Rejected: expected sequence {expected}, got {seq} (replay or reorder)")
            return
        try:
            inner = json.loads(aes_gcm.gcm_decrypt(key, p.record_nonce(APP, seq), data, p.record_aad(APP, seq)))
        except ValueError as error:
            print(f"Rejected: {error}")
            return
        print("GCM tag: valid")
        tx = inner["tx"]
        if auth:
            if not rsa_pki.verify(p.canonical(tx), bytes.fromhex(inner["signature"]), client_key):
                print("Rejected: the app's signature does not match this transaction")
                return
            print("App signature (RSA-2048, SHA-256): valid")
        print(f"Account {tx['account']}, amount {tx['amount']} EGP")
        reply = f"OK, transaction {seq} logged"
        sealed = aes_gcm.gcm_encrypt(key, p.record_nonce(MAINFRAME, seq), reply.encode(), p.record_aad(MAINFRAME, seq))
        p.send_json(conn, {"seq": seq, "data": sealed.hex()})
        print(f"Replied: {reply}")
        expected += 1


def main():
    auth = "--no-auth" not in sys.argv  # --no-auth = the old unsigned DH, only for the MITM demo
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else p.PORT
    print(f"Legacy Bank mainframe ({p.SUITE})")
    if auth:
        cert = rsa_pki.load("server_cert.json")
        print(f"Certificate: {cert['subject']}, RSA key {rsa_pki.key_id(rsa_pki.cert_public_key(cert))}, "
              f"issued by {cert['issuer']}")
    else:
        print("WARNING: authentication switched off (MITM demonstration only)")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((p.HOST, port))
        srv.listen(1)
        print(f"Waiting for the app on {p.HOST}:{port}")
        while True:
            conn, addr = srv.accept()
            with conn:
                try:
                    handle(conn, addr, auth)
                except (ConnectionError, ValueError, KeyError) as error:
                    print(f"Connection closed: {error}")


if __name__ == "__main__":
    main()
