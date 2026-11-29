"""Replay public and deterministic XChaCha vectors through the Python API."""
import argparse
from importlib import import_module
from pathlib import Path
import sys

from cryptography.hazmat.backends.openssl.backend import backend

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
xor = import_module("src.crypto.cipher.xchacha20.impl.python.abc_xchacha20").xor
aead = import_module("src.crypto.aead.xchacha20-poly1305.impl.python.abc_xchacha20_poly1305")


class BytesSubclass(bytes):
    pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    count = 0
    for line_number, row in enumerate(args.fixture.read_text(encoding="ascii").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        profile, operation, key, nonce, counter, aad, data, expected = row.split("|")
        secret, iv, header, payload = map(bytes.fromhex, (key, nonce, aad, data))
        if profile == "xchacha20" and operation == "xor" and not header:
            start = int(counter)
            try:
                actual = xor(secret, iv, start, payload)
            except ValueError:
                if expected != "!":
                    raise
                actual = None
        elif profile == "xchacha20-poly1305" and operation in {"seal", "open"} and not counter:
            actual = (aead.seal if operation == "seal" else aead.open_authenticated)(secret, iv, header, payload)
        else:
            raise SystemExit(f"Unknown profile or operation on line {line_number}")
        reference = None if expected == "!" else bytes.fromhex(expected)
        if actual != reference:
            raise SystemExit(f"XChaCha output differed on line {line_number}")
        count += 1
    if count == 0:
        raise SystemExit("No vectors selected")
    for invalid in (-1, 2**32, 0.5, True):
        try:
            xor(bytes(32), bytes(24), invalid, b"")
        except ValueError:
            continue
        raise SystemExit(f"Unexpectedly accepted counter {invalid}")
    try:
        xor(bytes(32), bytes(24), 0, BytesSubclass(b"a"))
    except TypeError:
        pass
    else:
        raise SystemExit("Unexpectedly accepted a bytes subclass")
    print(f"passed {count} vectors and 5 API checks; {backend.openssl_version_text()}")


if __name__ == "__main__":
    main()
