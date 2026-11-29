"""Replay signature verification vectors through the public Python SDKs."""

import argparse
from importlib import import_module
from pathlib import Path
import sys
from time import perf_counter_ns


HASHES = ("sha256", "sha384", "sha512")
PROFILES = (
    *(f"rsa{bits}-{scheme}-{digest}" for bits in (2048, 3072) for scheme in ("pkcs1", "pss") for digest in HASHES),
    "rsa4096-pkcs1-sha256", "rsa4096-pss-sha512",
    *(f"ecdsa-p384-{digest}" for digest in HASHES),
    "ecdsa-p521-sha512", "ecdsa-secp256k1-sha256", "ecdsa-p256-sha384",
)
SIZES = (16, 256, 4096)
REPETITIONS = 100


def load_sdk(name):
    return import_module(f"src.crypto.signature.{name}.impl.python.abc_{name.replace('-', '_')}")


def main(fixture, benchmark):
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    sdks = [load_sdk(name) for name in PROFILES]
    workloads = {}
    count = 0
    for line in fixture.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        profile_id, key, message, signature, outcome = line.split("|")
        index = int(profile_id) - 1
        inputs = tuple(map(bytes.fromhex, (key, message, signature)))
        sdk = sdks[index]
        if sdk.verify(*inputs) is not (outcome == "1"):
            raise AssertionError(f"{PROFILES[index]}: unexpected result at corpus case {count + 1}")
        count += 1
        size = len(inputs[1])
        if outcome == "1" and size in SIZES:
            workloads.setdefault((PROFILES[index], size), (sdk, inputs))
    if len(workloads) != len(PROFILES) * len(SIZES):
        raise AssertionError("The corpus is missing a valid workload")

    if benchmark:
        print("profile,workload_size,repetitions,elapsed_ns")
        for (name, size), (sdk, inputs) in workloads.items():
            start = perf_counter_ns()
            for _ in range(REPETITIONS):
                if not sdk.verify(*inputs):
                    raise AssertionError(f"{name} at {size} bytes: benchmark verification failed")
            print(f"{name},{size},{REPETITIONS},{perf_counter_ns() - start}")
    else:
        print(f"{count} signature verification cases passed (Python)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--bench", action="store_true")
    arguments = parser.parse_args()
    main(arguments.fixture, arguments.bench)
