"""Exercise every public AES mode against the shared corpus."""

import argparse
from importlib import import_module
from pathlib import Path
import sys
from time import perf_counter_ns

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


PROFILES = (
    "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "aes128-ctr", "aes192-ctr", "aes256-ctr",
    "aes128-cmac", "aes192-cmac", "aes256-cmac",
    "aes128-siv", "aes192-siv", "aes256-siv",
    "aes128-kw", "aes192-kw", "aes256-kw",
    "aes128-kwp", "aes192-kwp", "aes256-kwp",
    "aes128-xts", "aes256-xts",
)


def reject(operation, *parameters):
    try:
        operation(*parameters)
    except ValueError:
        return
    raise AssertionError(f"{operation.__module__} accepted invalid data")


def altered(data):
    return bytes((data[0] ^ 1,)) + data[1:] if data else b"\x01"


def reject_malformed_padding(sdk, key, context):
    # The one-block KWP form encrypts AIV || padded key with AES directly.
    for length, nonzero_pad in ((0, 0), (9, 0), (1, 1)):
        bad = bytes((0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, length,
                     0x42, 0, 0, 0, 0, 0, 0, nonzero_pad))
        cipher = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        packet = cipher.update(bad) + cipher.finalize()
        reject(sdk.open, key, context, packet)


def verify(name, sdk, key, context, plaintext, expected):
    if name.endswith("-cmac"):
        assert sdk.authenticate(key, plaintext) == expected, (name, "CMAC tag")
        reject(sdk.authenticate, key[1:], plaintext)
    else:
        assert sdk.seal(key, context, plaintext) == expected, (name, "seal")
        assert sdk.open(key, context, expected) == plaintext, (name, "open")
        reject(sdk.seal, key[1:], context, plaintext)

    if name.endswith("-siv"):
        reject(sdk.open, key, altered(context), expected)
        reject(sdk.open, key, context, altered(expected))
        reject(sdk.open, key, context, expected[:15])
        if len(expected) > 16:
            reject(sdk.open, key, context, expected[:16] + altered(expected[16:]))
    elif name.endswith(("-kw", "-kwp")):
        reject(sdk.open, key, context, altered(expected))
        reject(sdk.open, key, context, expected[1:])
        reject(sdk.seal, key, context, b"")
        if name.endswith("-kwp"):
            reject_malformed_padding(sdk, key, context)
    elif name.endswith("-ctr"):
        counter = b"\xff" * 16
        last_block = bytes(16)
        assert sdk.open(key, counter, sdk.seal(key, counter, last_block)) == last_block, name
        reject(sdk.seal, key, counter, bytes(17))
        reject(sdk.open, key, counter, bytes(17))
    elif name.endswith("-cbc"):
        reject(sdk.seal, key, context, b"")
        reject(sdk.seal, key, context, bytes(15))
        reject(sdk.open, key, context, bytes(17))
    elif name.endswith("-xts"):
        repeated = bytes(len(key))
        reject(sdk.seal, repeated, context, plaintext)
        reject(sdk.open, repeated, context, expected)
        reject(sdk.seal, key, context, bytes(15))


def benchmark(name, sdk, key):
    if name.endswith("-siv"):
        context = b"ABC benchmark context"
    else:
        context = bytes(16) if name.endswith(("-cbc", "-ctr", "-xts")) else b""
    for size in (16, 256, 4096):
        data = bytes((index * 29 + 7) & 255 for index in range(size))
        repeats = max(16, min(1000, 65536 // size))
        if name.endswith("-cmac"):
            function, parameters = sdk.authenticate, (key, data)
        else:
            function, parameters = sdk.seal, (key, context, data)
        for _ in range(8):
            function(*parameters)
        start = perf_counter_ns()
        for _ in range(repeats):
            function(*parameters)
        print(f"{name},{size},{repeats},{perf_counter_ns() - start}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    loaded = {}
    count = 0
    if args.bench:
        print("profile,payload_bytes,repetitions,elapsed_ns")
    for raw in args.corpus.read_text(encoding="utf8").splitlines():
        row = raw.strip()
        if not row or row.startswith("#"):
            continue
        number, *encoded = row.split("|")
        number = int(number)
        if not 1 <= number <= len(PROFILES):
            raise ValueError(f"Unrecognized profile ID {number}")
        name = PROFILES[number - 1]
        key, context, plaintext, expected = (bytes.fromhex(item) for item in encoded)
        first = name not in loaded
        if first:
            family = "mac" if name.endswith("-cmac") else "aead" if name.endswith("-siv") else "cipher"
            module = "abc_" + name.replace("-", "_")
            loaded[name] = import_module(f"src.crypto.{family}.{name}.impl.python.{module}")
        sdk = loaded[name]
        verify(name, sdk, key, context, plaintext, expected)
        if args.bench and first:
            benchmark(name, sdk, key)
        count += 1
    assert len(loaded) == len(PROFILES), "Exercise every public AES mode"
    if not args.bench:
        print(f"python: {count} AES mode vectors across {len(loaded)} profiles passed")


if __name__ == "__main__":
    main()
