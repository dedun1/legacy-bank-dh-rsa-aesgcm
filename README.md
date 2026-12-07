# Legacy Bank, Milestone 3: authenticated client-server cryptography

Python 3.10 or newer. No library to install: AES-256-GCM, Diffie-Hellman, RSA and the certificates are written by hand,
like DES in Milestone 2. Only Python's built-in modules are used (socket, secrets for random numbers, hashlib for SHA-256).

## Run it

    python rsa_pki.py        # once: makes the CA, the mainframe and app keys and certificates in pki/
    python verify.py         # tests against published answers, then Appendix A and B worked out
    python server.py         # terminal 1
    python client.py         # terminal 2
    python gcm_demo.py       # AES-256-GCM vs the ECB pattern from Milestone 2

## Man-in-the-middle demonstration (three terminals, in this order)

Before the fix (unsigned DH, attack works):

    python server.py --port 5001 --no-auth
    python mitm.py
    python client.py --no-auth

After the fix (signed DH, the app refuses):

    python server.py --port 5001
    python mitm.py
    python client.py

## Files

| File | Job |
|---|---|
| aes_gcm.py | AES-256 block cipher and GCM mode (encryption + tag) |
| dh.py | Ephemeral Diffie-Hellman (2048-bit group 14) and HKDF key derivation |
| rsa_pki.py | RSA key generation, signatures (PKCS#1 v1.5, SHA-256) and certificates from our own CA |
| protocol.py | Message framing, handshake transcript, GCM nonce and AAD |
| server.py | Mainframe: signed DH handshake, decrypts, checks the app's signature on each transaction |
| client.py | Mobile app: checks the mainframe's certificate and signature, signs and encrypts each transaction |
| mitm.py | Attacker that swaps the DH values (demonstration only) |
| gcm_demo.py | Shows repeated blocks no longer repeat, and a changed bit is rejected |
| verify.py | Known-answer tests, Appendix A (DH) and Appendix B (RSA) |

`pki/ca_private.json` is kept here only so the demo can make certificates. In a real bank the CA key stays offline.
