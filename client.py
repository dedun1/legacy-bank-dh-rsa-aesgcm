import datetime
import json
import secrets
import socket
import sys

import aes_gcm
import dh
import protocol as p
import rsa_pki

APP, MAINFRAME = 1, 2  # direction numbers used in the GCM nonce


def ask(prompt):
    value = input(prompt).strip()
    if not sys.stdin.isatty():
        print(value)  # typed input came from a file: show it on screen
    return value

def is_amount(text):  # digits, optionally with a dot and up to 2 decimals, above 0
    whole, _, cents = text.partition(".")
    digits = "0123456789"
    return (whole != "" and all(c in digits for c in whole + cents) and len(cents) <= 2
            and float(text) > 0)


def handshake(sock, auth):  # returns the AES-256 session key, or None if the server is fake
    client_nonce = secrets.token_bytes(32)
    private, public = dh.make_keypair()  # new private number, used for this session only
    hello = {"nonce": client_nonce.hex(), "dh_public": format(public, "x")}
    if auth:
        hello["cert"] = rsa_pki.load("client_cert.json")
    p.send_json(sock, hello)
    reply = p.recv_json(sock)
    server_nonce, server_dh = bytes.fromhex(reply["nonce"]), int(reply["dh_public"], 16)
    if auth:
        try:
            server_key = rsa_pki.check_certificate(reply["cert"], rsa_pki.load("ca_cert.json"), "server")
        except (ValueError, KeyError) as error:
            print(f"Server certificate: NOT valid ({error}). Closing without sending anything.")
            return None
        print(f"Server certificate: {reply['cert']['subject']}, issued by {reply['cert']['issuer']}: valid")
        signed = p.transcript(client_nonce, server_nonce, public, server_dh)
        if not rsa_pki.verify(signed, bytes.fromhex(reply["signature"]), server_key):
            print("Server signature on the DH values: NOT valid.")
            print("Someone changed the key exchange (man in the middle). Closing without sending anything.")
            return None
        print("Server signature on the DH values: valid")
    key = dh.derive_key(dh.shared_secret(server_dh, private), client_nonce + server_nonce)
    del private  # thrown away: a stolen device later cannot rebuild this key
    print(f"DH public values: app {dh.fingerprint(dh.to_bytes(public))}, "
          f"mainframe {dh.fingerprint(dh.to_bytes(server_dh))}")
    print(f"Session key (HKDF-SHA256 of the DH secret): fingerprint {dh.fingerprint(key)}")
    return key


def main():
    auth = "--no-auth" not in sys.argv  # --no-auth = the old unsigned DH, only for the MITM demo
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else p.PORT
    print(f"Legacy Bank mobile app ({p.SUITE})")
    my_key = rsa_pki.load("client_private.json") if auth else None
    with socket.create_connection((p.HOST, port)) as sock:
        print(f"Connected to the mainframe at {p.HOST}:{port}.")
        key = handshake(sock, auth)
        if key is None:
            return
        seq = 0
        while True:
            print()
            account = ask("Account number (q to quit): ")
            if account.lower() in ("q", "quit"):
                print("Bye.")
                break
            if not (account and all(c in "0123456789" for c in account)):
                print("Account number must be digits only.")
                continue
            amount = ask("Amount (EGP): ")
            if not is_amount(amount):
                print("Amount must be a number above 0, like 2599 or 2599.50.")
                continue
            seq += 1
            tx = {"seq": seq, "account": account, "amount": amount,
                  "time": datetime.datetime.now().isoformat(timespec="seconds")}
            inner = {"tx": tx}
            print(f"Transaction {seq}: {account} | {amount}")
            if auth:
                signature = rsa_pki.sign(p.canonical(tx), my_key)  # proves the app sent it
                inner["signature"] = signature.hex()
                print(f"Signed with the app's RSA key: {signature[:8].hex().upper()}... ({len(signature)} bytes)")
            nonce = p.record_nonce(APP, seq)
            sealed = aes_gcm.gcm_encrypt(key, nonce, json.dumps(inner).encode(), p.record_aad(APP, seq))
            print(f"AES-256-GCM: nonce {nonce.hex().upper()}, {len(sealed) - 16} bytes ciphertext, "
                  f"tag {sealed[-16:].hex().upper()}")
            p.send_json(sock, {"seq": seq, "data": sealed.hex()})
            try:
                answer = p.recv_json(sock)
                reply = aes_gcm.gcm_decrypt(key, p.record_nonce(MAINFRAME, seq), bytes.fromhex(answer["data"]),
                                            p.record_aad(MAINFRAME, seq)).decode()
            except (ConnectionError, ValueError) as error:
                print(f"No valid reply from the mainframe ({error}).")
                break
            print(f"Mainframe says: {reply}")


if __name__ == "__main__":
    try:
        main()
    except EOFError:  # input ran out (for example a file of test inputs)
        pass
    except ConnectionRefusedError:
        print("The mainframe is not running. Start server.py first.")
