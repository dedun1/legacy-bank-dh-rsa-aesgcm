import json
import struct

import dh

HOST, PORT = "127.0.0.1", 5000
HEADER = struct.Struct("!I")  # 4-byte length in front of every message, as in Milestone 2
SUITE = "DHE-RSA-2048 / AES-256-GCM / SHA-256"  # what this system uses, written once


def send_json(sock, obj):  # dict -> JSON bytes -> [4-byte length][bytes]
    payload = json.dumps(obj).encode()
    sock.sendall(HEADER.pack(len(payload)) + payload)

def recv_exact(sock, n):  # TCP may deliver a message in pieces, so keep reading
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf

def recv_json(sock):  # read the 4-byte length, then exactly that many bytes
    (length,) = HEADER.unpack(recv_exact(sock, HEADER.size))
    return json.loads(recv_exact(sock, length))

def transcript(client_nonce, server_nonce, client_dh, server_dh):  # what the server signs
    return (b"LegacyBank DHE v1" + client_nonce + server_nonce
            + dh.to_bytes(client_dh) + dh.to_bytes(server_dh))  # both DH values, both nonces

def record_nonce(direction, seq):  # 12 bytes: direction (app=1, mainframe=2) + sequence number
    return direction.to_bytes(4, "big") + seq.to_bytes(8, "big")  # never repeats under one key

def record_aad(direction, seq):  # sent in clear but protected by the tag: no reordering or replay
    return f"dir={direction};seq={seq}".encode()

def canonical(obj):  # same dict -> same bytes every time, so signatures can be checked
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
