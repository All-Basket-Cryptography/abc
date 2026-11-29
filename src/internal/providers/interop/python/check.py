"""Exercise all public Python interoperability SDKs against the shared corpus."""

import argparse
from importlib import import_module
from pathlib import Path
import sys
from time import perf_counter_ns


PROFILES = (
    "sha1", "sm3", "ripemd160", "keccak-256",
    "hmac-sha1", "hmac-sm3", "hmac-ripemd160", "hmac-sha224",
    "hmac-sha512-224", "hmac-sha512-256", "hmac-sha3-224", "hmac-sha3-384",
    "hotp-sha1", "totp-sha1", "totp-sha256", "totp-sha512",
    "pbkdf2-hmac-sha1", "hkdf-sha3-256", "hkdf-sha3-512", "hkdf-sm3",
)


def load(index):
    name = PROFILES[index]
    family = "hash" if index < 4 else "mac" if index < 12 else "otp" if index < 16 else "kdf"
    module = f"src.crypto.{family}.{name}.impl.python.abc_{name.replace('-', '_')}"
    return import_module(module)


def call(index, sdk, key, message, context, factor, size):
    if index < 4:
        return sdk.digest(message)
    if index < 12:
        return sdk.authenticate(key, message)
    if index < 16:
        return sdk.generate(key, factor, size)
    if index == 16:
        return sdk.derive(key, message, factor, size)
    return sdk.derive(key, message, context, size)


def reject(operation, *args):
    try:
        operation(*args)
    except ValueError:
        return
    raise AssertionError(f"{operation.__module__} accepted invalid input")


def boundary_checks(index, sdk):
    key = bytes(range(20))
    if 12 <= index < 16:
        reject(sdk.generate, key[:15], 0, 6)
        for factor in (-1, 1 << 64):
            reject(sdk.generate, key, factor, 6)
        for digits in (5, 9, 6.5):
            reject(sdk.generate, key, 0, digits)
        if index >= 13:
            assert sdk.generate(key, 30, 8) == sdk.generate(key, 59, 8), "TOTP Unix-time window"
    elif index == 16:
        for rounds in (0, -1, 0.5, 1 << 31):
            reject(sdk.derive, key, b"", rounds, 16)
        for size in (0, -1, 1 << 31):
            reject(sdk.derive, key, b"", 1, size)
    elif index >= 17:
        maximum = (64 if index == 18 else 32) * 255
        for size in (-1, maximum + 1):
            reject(sdk.derive, key, b"", b"", size)


def synthetic(length, bias=0):
    return bytes((i * 29 + 7 + bias) & 255 for i in range(length))


def benchmark(sdks):
    key = synthetic(32, 5)
    salt = synthetic(16, 6)
    context = synthetic(16, 7)
    print("profile,workload_size,repetitions,elapsed_ns")
    for index, sdk in enumerate(sdks):
        sizes = (16, 256, 4096) if index < 12 else (6, 7, 8) if index < 16 else (16, 32, 64)
        for size in sizes:
            message = synthetic(size) if index < 12 else salt
            factor = 1000 if index == 16 else 1700000000 if 12 <= index < 16 else 0
            repeats = 24 if index == 16 else max(16, min(1000, 65536 // size)) if index < 12 else 400
            args = index, sdk, key, message, context, factor, size
            for _ in range(8):
                call(*args)
            start = perf_counter_ns()
            for _ in range(repeats):
                call(*args)
            print(f"{PROFILES[index]},{size},{repeats},{perf_counter_ns() - start}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    sdks = [load(index) for index in range(len(PROFILES))]
    if args.bench:
        benchmark(sdks)
        return
    counts = [0] * len(PROFILES)
    for line in args.corpus.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        profile, key, message, context, factor, size, expected = line.split("|")
        index = int(profile) - 1
        actual = call(index, sdks[index], *map(bytes.fromhex, (key, message, context)), int(factor), int(size))
        assert actual == bytes.fromhex(expected), (PROFILES[index], "published or generated vector")
        counts[index] += 1
    for index, sdk in enumerate(sdks):
        assert counts[index], f"No vectors for {PROFILES[index]}"
        boundary_checks(index, sdk)
    print(f"python: {sum(counts)} shared vectors across {len(PROFILES)} profiles; boundary checks passed")


if __name__ == "__main__":
    main()
