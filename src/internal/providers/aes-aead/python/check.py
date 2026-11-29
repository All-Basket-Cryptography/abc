"""Replay AES AEAD public vectors and structural limits through CPython."""
import argparse
from importlib import import_module
from pathlib import Path
import re
import sys
from cryptography.hazmat.backends.openssl.backend import backend

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    operations = {"seal": "seal", "open": "open_authenticated"}
    count = 0
    for number, row in enumerate(args.fixture.read_text(encoding="ascii").splitlines(), start=1):
        if not row or row.startswith("#"):
            continue
        profile, operation, *fields, expected = row.split("|")
        if not re.fullmatch(r"[a-z0-9-]+", profile):
            raise ValueError(f"Invalid AEAD profile {profile!r} on row {number}")
        module = f"abc_{profile.replace('-', '_')}"
        algorithm = import_module(f"src.crypto.aead.{profile}.impl.python.{module}")
        actual = getattr(algorithm, operations[operation])(*map(bytes.fromhex, fields))
        reference = None if expected == "!" else bytes.fromhex(expected)
        if actual != reference:
            raise SystemExit(f"Row {number}: {profile}/{operation} differed from reference")
        count += 1
    if count == 0:
        raise SystemExit("No vectors selected")
    print(f"passed {count} vectors; {backend.openssl_version_text()}")


if __name__ == "__main__":
    main()
