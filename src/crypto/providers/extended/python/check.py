"""Replay the extended KAT format against the native Python entries."""
import argparse
import ssl
from pathlib import Path

from cryptography.hazmat.backends.openssl.backend import backend

import core


def evaluate(profile, operation, key, message, salt, info, nonce, aad, iterations, length):
    if operation == "hash":
        return core.digest(profile, message, length if profile == "shake128" else None)
    if operation == "mac":
        return core.authenticate(profile, key, message)
    if operation == "derive":
        if profile in core.HKDFS:
            return core.hkdf(profile, key, salt, info, length)
        return core.pbkdf2(profile, key, salt, iterations, length)
    if operation in ("encrypt", "decrypt"):
        return core.aes_block(profile, key, message, decrypt=operation == "decrypt")
    if profile == "aes128-gcm":
        if operation == "seal":
            return core.seal(key, nonce, aad, message)
        if operation == "open":
            return core.open_authenticated(key, nonce, aad, message)
    raise ValueError(f"Unknown vector operation {profile}/{operation}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vectors", type=Path)
    parser.add_argument("profile", nargs="?")
    args = parser.parse_args()
    count = 0
    for number, line in enumerate(args.vectors.read_text(encoding="ascii").splitlines(), start=1):
        if not line or line.startswith("#"):
            continue
        profile, operation, *fields = line.split("|")
        if args.profile is not None and profile != args.profile:
            continue
        key, message, salt, info, nonce, aad = map(bytes.fromhex, fields[:6])
        iterations, length = (int(x or "0") for x in fields[6:8])
        expected = None if fields[8] == "!" else bytes.fromhex(fields[8])
        actual = evaluate(profile, operation, key, message, salt, info, nonce, aad, iterations, length)
        if actual != expected:
            raise SystemExit(f"Vector {number} failed ({profile}/{operation})")
        count += 1
    if count == 0:
        raise SystemExit("No vectors found")
    print(f"passed {count} vectors; hashlib runtime {ssl.OPENSSL_VERSION}; "
          f"cryptography {backend.openssl_version_text()}")


if __name__ == "__main__":
    main()
