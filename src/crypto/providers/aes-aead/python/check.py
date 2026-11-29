"""Replay AES AEAD public vectors and structural limits through CPython."""
import argparse
from pathlib import Path
from cryptography.hazmat.backends.openssl.backend import backend

from core import open_authenticated, seal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    operations = {"seal": seal, "open": open_authenticated}
    count = 0
    for number, row in enumerate(args.fixture.read_text(encoding="ascii").splitlines(), start=1):
        if not row or row.startswith("#"):
            continue
        profile, operation, *fields, expected = row.split("|")
        actual = operations[operation](profile, *map(bytes.fromhex, fields))
        value = "!" if actual is None else actual.hex()
        if value != expected:
            raise SystemExit(f"Row {number}: {profile}/{operation} differed from reference")
        count += 1
    if count == 0:
        raise SystemExit("No vectors selected")
    print(f"passed {count} vectors; {backend.openssl_version_text()}")


if __name__ == "__main__":
    main()
