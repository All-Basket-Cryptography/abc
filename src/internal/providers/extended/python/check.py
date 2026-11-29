"""Replay the extended KAT format against the native Python entries."""
import argparse
from importlib import import_module
import re
import ssl
import sys
from pathlib import Path

from cryptography.hazmat.backends.openssl.backend import backend

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))

FAMILIES = {
    "hash": "hash", "mac": "mac", "derive": "kdf", "encrypt": "cipher", "decrypt": "cipher",
    "seal": "aead", "open": "aead",
}

def evaluate(profile, operation, key, message, salt, info, nonce, aad, iterations, length):
    family = FAMILIES.get(operation)
    if family is None or not re.fullmatch(r"[a-z0-9-]+", profile):
        raise ValueError(f"Unknown vector operation {profile}/{operation}")
    module = f"abc_{profile.replace('-', '_')}"
    algorithm = import_module(f"src.crypto.{family}.{profile}.impl.python.{module}")
    if operation == "hash":
        return algorithm.digest(message, length) if profile == "shake128" else algorithm.digest(message)
    if operation == "mac":
        return algorithm.authenticate(key, message)
    if operation == "derive":
        return algorithm.derive(key, salt, info if profile.startswith("hkdf-") else iterations, length)
    if operation in ("encrypt", "decrypt"):
        return (algorithm.encrypt if operation == "encrypt" else algorithm.decrypt)(key, message)
    return (algorithm.seal if operation == "seal" else algorithm.open_authenticated)(key, nonce, aad, message)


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
