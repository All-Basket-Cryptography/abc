"""Replay KDF fixture vectors or benchmark the public Python derivation APIs."""

import argparse
from importlib import import_module
from pathlib import Path
from ssl import OPENSSL_VERSION
import sys
from time import perf_counter_ns


sys.path.insert(0, str(Path(__file__).resolve().parents[5]))

_DIGESTS = ("sha256", "sha384", "sha512", "sha3-256")
_FAMILIES = ("kbkdf-ctr-hmac", "onestep", "onestep-hmac", "x963kdf")
_PROFILES = tuple(f"{family}-{digest}" for family in _FAMILIES for digest in _DIGESTS) + (
    "tls13-expand-label-sha256", "tls13-expand-label-sha384", "kbkdf-kmac128", "kbkdf-kmac256",
)


def load(profile):
    filename = "abc_" + profile.replace("-", "_")
    return import_module(f"src.crypto.kdf.{profile}.impl.python.{filename}").derive


def arguments_for(profile, secret, info, salt, label, length):
    if profile.startswith("onestep-hmac-"):
        return secret, info, salt, length
    if profile.startswith(("tls13-", "kbkdf-kmac")):
        return secret, label, info, length
    return secret, info, length


def check(apis, fixture):
    passed = rejected = 0
    seen = set()
    for line in fixture.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        profile, secret, info, salt, label, length, expected = line.split("|")
        derive = apis[profile]
        inputs = arguments_for(profile, *map(bytes.fromhex, (secret, info, salt, label)), int(length))
        description = f"{profile} vector {passed + rejected + 1}"
        if expected == "!":
            try:
                derive(*inputs)
            except ValueError:
                rejected += 1
            else:
                raise AssertionError(f"{description} accepted invalid input")
        else:
            actual = derive(*inputs)
            if actual != bytes.fromhex(expected):
                raise AssertionError(f"{description} expected {expected}, got {actual.hex()}")
            passed += 1
            seen.add(profile)
    if seen != set(apis):
        raise AssertionError("expected a positive vector for every profile")
    print(f"passed {passed} vectors and {rejected} rejection cases across {len(seen)} profiles; "
          f"Python {sys.version.split()[0]}; {OPENSSL_VERSION}")


def benchmark(apis):
    cases = ((32, 1024), (64, 512), (1024, 64))
    print("profile,size,repetitions,elapsed_ns")
    for profile, derive in apis.items():
        secret = bytes(range(48 if profile == "tls13-expand-label-sha384" else 32))
        for length, repetitions in cases:
            inputs = arguments_for(
                profile, secret, b"ABC benchmark context", b"\xa5" * 32, b"ABC benchmark", length,
            )
            for _ in range(4):
                derive(*inputs)
            start = perf_counter_ns()
            for _ in range(repetitions):
                output = derive(*inputs)
            elapsed = perf_counter_ns() - start
            if len(output) != length:
                raise AssertionError(f"{profile} returned an unexpected output length")
            print(f"{profile},{length},{repetitions},{elapsed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    apis = {profile: load(profile) for profile in _PROFILES}
    if args.bench:
        benchmark(apis)
    else:
        check(apis, args.fixture)


if __name__ == "__main__":
    main()
