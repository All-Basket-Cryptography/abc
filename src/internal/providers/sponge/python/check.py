"""Exercise the public Python sponge SDKs with shared known answers or benchmarks."""

import argparse
from importlib import import_module
from pathlib import Path
import sys
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))

_PREFIXES = (
    "cshake", "kmac", "kmacxof", "tuplehash", "tuplehashxof",
    "parallelhash", "parallelhashxof", "turboshake", "kt",
)
_PROFILES = tuple(f"{prefix}{strength}" for prefix in _PREFIXES for strength in (128, 256)) + (
    "ascon-hash256", "ascon-xof128",
)


def load(profile):
    is_mac = profile.startswith("kmac")
    family = "mac" if is_mac else "hash"
    filename = "abc_" + profile.replace("-", "_")
    api = import_module(f"src.crypto.{family}.{profile}.impl.python.{filename}")
    return api.authenticate if is_mac else api.digest


def prepare(profile, message, name, custom, key, items, block_size, domain, length):
    if profile.startswith("cshake"):
        return message, name, custom, length
    if profile.startswith("kmac"):
        return key, message, custom, length
    if profile.startswith("tuplehash"):
        return items, custom, length
    if profile.startswith("parallelhash"):
        return message, block_size, custom, length
    if profile.startswith("turboshake"):
        return message, domain, length
    if profile.startswith("kt"):
        return message, custom, length
    if profile == "ascon-hash256":
        return (message,)
    return message, length


def check(fixture, apis):
    passed = rejected = 0
    seen = set()
    for line in fixture.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        profile, message, name, custom, key, items, block_size, domain, length, expected = line.split("|")
        arguments = prepare(
            profile, *map(bytes.fromhex, (message, name, custom, key)),
            [] if items == "-" else list(map(bytes.fromhex, items.split(","))),
            int(block_size or "0"), int(domain or "0"), int(length),
        )
        run = apis[profile]
        if expected == "!":
            try:
                run(*arguments)
            except ValueError:
                rejected += 1
            else:
                raise AssertionError(f"{profile} row {passed + rejected + 1} accepted invalid input")
        else:
            actual = run(*arguments).hex()
            if actual != expected:
                raise AssertionError(f"{profile} row {passed + rejected + 1} expected {expected}, got {actual}")
            passed += 1
            seen.add(profile)
    if seen != set(apis):
        raise AssertionError("expected successful vectors for every profile")
    print(f"passed {passed} vectors and {rejected} rejection cases across {len(seen)} profiles; Python {sys.version.split()[0]}")


def benchmark(apis):
    cases = [(size, repetitions, bytes(i % 251 for i in range(size)))
             for size, repetitions in ((64, 64), (4096, 8), (65536, 3))]
    print("profile,size,repetitions,elapsed_ns")
    for profile, run in apis.items():
        for size, repetitions, message in cases:
            arguments = prepare(profile, message, b"", b"ABC benchmark", b"\xa5" * 32, [message], 8192, 0x1F, 32)
            run(*arguments)
            start = perf_counter_ns()
            for _ in range(repetitions):
                output = run(*arguments)
            elapsed = perf_counter_ns() - start
            if len(output) != 32:
                raise AssertionError(f"{profile} returned an unexpected output length")
            print(f"{profile},{size},{repetitions},{elapsed}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    apis = {profile: load(profile) for profile in _PROFILES}
    if args.bench:
        benchmark(apis)
    else:
        check(args.fixture, apis)


if __name__ == "__main__":
    main()
