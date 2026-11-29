"""Replay AES feedback, CBC ciphertext stealing and GMAC through the public SDKs."""

import argparse
from importlib import import_module
from pathlib import Path
import sys
from time import perf_counter_ns


_MODES = ("cfb8", "cfb128", "ofb", "cbc-cs1", "cbc-cs2", "cbc-cs3", "gmac")
_PROFILES = tuple(
    (f"aes{bits}-{mode}", "mac" if mode == "gmac" else "cipher",
     (17, 257, 4097) if mode.startswith("cbc") else (16, 256, 4096))
    for mode in _MODES
    for bits in (128, 192, 256)
)
_REPETITIONS = 100


def _load_sdk(profile):
    name, category, _ = profile
    return import_module(f"src.crypto.{category}.{name}.impl.python.abc_{name.replace('-', '_')}")


def _assert_rejected(function, arguments, label):
    try:
        function(*arguments)
    except ValueError:
        return
    raise AssertionError(f"{label}: expected {function.__name__} to reject invalid input")


def _exercise(sdk, authentication, operands, expected, label):
    if expected is None:
        if authentication:
            _assert_rejected(sdk.authenticate, operands, label)
            assert not sdk.verify(*operands, bytes(16)), label
        else:
            _assert_rejected(sdk.seal, operands, label)
            _assert_rejected(sdk.open, operands, label)
        return

    if authentication:
        assert sdk.authenticate(*operands) == expected, label
        assert sdk.verify(*operands, expected), label
        altered = bytes((expected[0] ^ 1,)) + expected[1:]
        assert not sdk.verify(*operands, altered), label
        assert not sdk.verify(*operands, expected[:15]), label
    else:
        key, context, plaintext = operands
        assert sdk.seal(*operands) == expected, label
        assert sdk.open(key, context, expected) == plaintext, label


def _benchmark(samples):
    print("profile,operation,workload_size,repetitions,elapsed_ns")
    for (name, size), (sdk, authentication, operands, output) in samples.items():
        key, context, input_data = operands
        if authentication:
            operations = (
                ("authenticate", sdk.authenticate, operands, output),
                ("verify", sdk.verify, (*operands, output), True),
            )
        else:
            operations = (
                ("seal", sdk.seal, operands, output),
                ("open", sdk.open, (key, context, output), input_data),
            )
        for operation, function, arguments, expected in operations:
            start = perf_counter_ns()
            for _ in range(_REPETITIONS):
                result = function(*arguments)
            elapsed = perf_counter_ns() - start
            assert result == expected, (name, operation, size)
            print(f"{name},{operation},{size},{_REPETITIONS},{elapsed}")


def main(vectors, benchmark):
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    sdks = tuple(map(_load_sdk, _PROFILES))
    samples = {}
    count = 0
    for line in vectors.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        profile_id, key, context, input_data, expected = line.split("|")
        index = int(profile_id) - 1
        name, category, sizes = _PROFILES[index]
        arguments = tuple(map(bytes.fromhex, (key, context, input_data)))
        output = None if expected == "-" else bytes.fromhex(expected)
        count += 1
        _exercise(sdks[index], category == "mac", arguments, output, f"{name}, vector {count}")
        size = len(arguments[2])
        if output is not None and size in sizes:
            samples.setdefault((name, size), (sdks[index], category == "mac", arguments, output))

    if benchmark:
        assert len(samples) == len(_PROFILES) * 3, "Missing benchmark vectors"
        _benchmark(samples)
    else:
        print(f"{count} AES mode vectors passed (Python)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vectors", type=Path)
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    main(options.vectors, options.bench)
