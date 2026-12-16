#!/usr/bin/env python3
"""Writes the seed corpus of the fuzz targets: fuzz/corpus/pem/ and fuzz/corpus/secp256r1/.

  python3 fuzz/make_seeds.py

The seeds are checked in; this script says how they were made (openssl makes one test key and one
signature for the secp256r1 seeds). It is deterministic except for that key, so run it again only
to change the seeds on purpose.
"""

import base64
import hashlib
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent / "corpus"


def write(target: str, name: str, data: bytes) -> None:
    d = ROOT / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)


def pem_text(banner: str, body: bytes, eol: str = "\n", width: int = 64) -> bytes:
    b64 = base64.b64encode(body).decode()
    lines = [b64[i:i + width] for i in range(0, len(b64), width)]
    return (f"-----BEGIN {banner}-----{eol}" + "".join(l + eol for l in lines) +
            f"-----END {banner}-----{eol}").encode()


def pem_seeds() -> None:
    body = bytes(range(200))
    write("pem", "one-object", b"\x3f" + pem_text("TEST", body))
    write("pem", "crlf", b"\x3f" + pem_text("TEST", body, "\r\n"))
    write("pem", "line64-flags", b"\xff" + pem_text("CERTIFICATE", body, width=76))
    write("pem", "empty-banner", b"\x00" + pem_text("", b"\x00\x01\x02\x03"))
    write("pem", "empty-object", b"\x00-----BEGIN TEST-----\n-----END TEST-----\n")
    write("pem", "two-objects", b"\x07" + pem_text("A", b"first") + b"text between\n" + pem_text("B", b"second"))
    write("pem", "one-byte-pieces", b"\x00" + pem_text("TEST", body))
    write("pem", "bad-base64", b"\x3f-----BEGIN TEST-----\n!!!!\n-----END TEST-----\n")
    write("pem", "no-end", b"\x3f-----BEGIN TEST-----\nAAEC\n")
    write("pem", "mismatched-end", b"\x3f-----BEGIN A-----\nAAEC\n-----END B-----\n")
    write("pem", "long-banner", b"\x3f" + pem_text("X" * 200, b"\x01"))


def der_ints(sig: bytes) -> tuple[int, int]:
    """r and s of a DER ECDSA signature (SEQUENCE of two INTEGERs)."""
    assert sig[0] == 0x30
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7F)
    out = []
    for _ in range(2):
        assert sig[i] == 0x02
        n = sig[i + 1]
        out.append(int.from_bytes(sig[i + 2:i + 2 + n], "big"))
        i += 2 + n
    return out[0], out[1]


def secp256r1_seeds() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        t = pathlib.Path(tmp)
        key, hash_file = t / "key.pem", t / "hash.bin"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
                       check=True, capture_output=True)
        pub = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout[-65:]
        assert pub[0] == 4 and len(pub) == 65
        h = hashlib.sha256(b"nim-bearssl fuzz seed").digest()
        hash_file.write_bytes(h)
        der = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-in", str(hash_file)],
                             check=True, capture_output=True).stdout
    r, s = der_ints(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    raw = lambda hl, sl, qs: bytes([0, hl, sl, qs])
    write("secp256r1", "raw-valid", raw(32, 64, 0) + h + sig + pub)
    write("secp256r1", "raw-changed-signature", raw(32, 64, 0) + h + sig[:-1] + bytes([sig[-1] ^ 1]) + pub)
    write("secp256r1", "raw-odd-signature", raw(32, 63, 0) + h + sig[:63] + pub)
    write("secp256r1", "raw-short-key", raw(32, 64, 33) + h + sig + pub[:33])
    write("secp256r1", "raw-empty-hash", raw(0, 64, 0) + sig + pub)
    write("secp256r1", "raw-long-hash", raw(64, 64, 0) + h + h + sig + pub)
    write("secp256r1", "raw-zero-signature", raw(32, 64, 0) + h + bytes(64) + pub)
    write("secp256r1", "raw-zero-hash", raw(32, 64, 0) + bytes(32) + sig + pub)
    write("secp256r1", "raw-empty-signature", raw(32, 0, 0) + h + pub)
    write("secp256r1", "signed", bytes([0x80, 0, 1]) + h)
    write("secp256r1", "signed-last-byte", bytes([0x80, 63, 0x80]) + h)


if __name__ == "__main__":
    pem_seeds()
    secp256r1_seeds()
    print("seeds written to", ROOT)
