"""Build the public C key-derivation APIs and replay or benchmark them."""
import argparse
import ctypes as c
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[3]
SUPPORT = runpy.run_path(str(SOURCE / "crypto/kdf/argon2id/impl/c/openssl_support.py"))
SYMBOLS = """
OPENSSL_cleanse
EVP_MD_fetch EVP_MD_free EVP_MD_CTX_new EVP_MD_CTX_free
EVP_DigestInit_ex2 EVP_DigestUpdate EVP_DigestFinal_ex
EVP_MAC_fetch EVP_MAC_free EVP_MAC_CTX_new EVP_MAC_CTX_free EVP_MAC_init EVP_MAC_update EVP_MAC_final
OSSL_PARAM_construct_utf8_string OSSL_PARAM_construct_end
""".split()
PROFILES = (
    "kbkdf-ctr-hmac-sha256",
    "kbkdf-ctr-hmac-sha384",
    "kbkdf-ctr-hmac-sha512",
    "kbkdf-ctr-hmac-sha3-256",
    "onestep-sha256",
    "onestep-sha384",
    "onestep-sha512",
    "onestep-sha3-256",
    "onestep-hmac-sha256",
    "onestep-hmac-sha384",
    "onestep-hmac-sha512",
    "onestep-hmac-sha3-256",
    "x963kdf-sha256",
    "x963kdf-sha384",
    "x963kdf-sha512",
    "x963kdf-sha3-256",
    "tls13-expand-label-sha256",
    "tls13-expand-label-sha384",
    "kbkdf-kmac128",
    "kbkdf-kmac256",
)


class Bytes(c.Structure):
    _fields_ = [("data", c.c_char_p), ("size", c.c_size_t)]


class Inputs(c.Structure):
    _fields_ = [(field, Bytes) for field in ("secret", "info", "salt", "label")]


def inputs(*fields):
    return Inputs(*(Bytes(field, len(field)) for field in fields))


def run_vectors(run, fixture):
    count = 0
    for line, row in enumerate(fixture.read_text(encoding="ascii").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        profile, secret, info, salt, label, size, expected = row.split("|")
        vector = inputs(*(bytes.fromhex(field) for field in (secret, info, salt, label)))
        fill = bytes([0xa5]) * int(size)
        output = (c.c_uint8 * len(fill)).from_buffer_copy(fill)
        status = run(PROFILES.index(profile), c.byref(vector), output, len(output), 1)
        if expected == "!":
            if status != 1 or bytes(output) != fill:
                raise ValueError(f"line {line} {profile}: expected rejection and unchanged output, got {status}")
        elif status or bytes(output) != bytes.fromhex(expected):
            raise ValueError(f"line {line} {profile}: got {bytes(output).hex()} (status {status}), want {expected}")
        count += 1
    if not count:
        raise ValueError("fixture has no vectors")
    print(f"passed {count} vectors")


def benchmark(run):
    print("profile,size,repetitions,elapsed_ns")
    for index, profile in enumerate(PROFILES):
        key = bytes(range(48 if profile == "tls13-expand-label-sha384" else 32))
        vector = inputs(key, b"ABC benchmark context", bytes([0xa5]) * 32, b"ABC benchmark")
        for size in (32, 64, 1024):
            output = (c.c_uint8 * size)()
            repetitions = 1
            while True:
                before = perf_counter_ns()
                status = run(index, c.byref(vector), output, size, repetitions)
                elapsed = perf_counter_ns() - before
                if status:
                    raise RuntimeError(f"{profile} rejected benchmark inputs ({status})")
                if elapsed >= 25_000_000:
                    print(f"{profile},{size},{repetitions},{elapsed}")
                    break
                repetitions *= 2


def run_library(options):
    library = c.CDLL(str(options.library))
    run = library.abc_key_derivation_vectors
    run.argtypes = (c.c_size_t, c.POINTER(Inputs), c.POINTER(c.c_uint8), c.c_size_t, c.c_size_t)
    run.restype = c.c_int
    if options.benchmark:
        benchmark(run)
    else:
        run_vectors(run, options.fixture)


def build(directory, options):
    sources = [HERE / "key_derivation.c", HERE / "vectors.c", HERE.parent.parent / "sponge/c/sponge.c",
               SOURCE / "crypto/hash/keccak-p1600/impl/c/abc_keccak_p1600_c.c"]
    flags = ["-I", str(SOURCE)]
    if sys.platform == "win32":
        library, _ = SUPPORT["build"](directory, options, sources, flags, SYMBOLS)
        return library

    library = directory / "checks.so"
    cflags = shlex.split(SUPPORT["run"](["pkg-config", "--cflags", "libcrypto"]))
    libs = shlex.split(SUPPORT["run"](["pkg-config", "--libs", "libcrypto"]))
    if options.ubsan:
        flags.extend(["-fsanitize=undefined", "-fsanitize-trap=undefined"])
    SUPPORT["run"](["clang", "-std=c11", "-O2", "-fPIC", "-shared", *flags, *cflags,
                    *sources, *libs, "-o", library], cwd=directory)
    return library


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, nargs="?", default=HERE.parent / "vectors.txt")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--library", type=Path, help=argparse.SUPPRESS)
    SUPPORT["options"](parser)
    options = parser.parse_args()
    if options.library is not None:
        run_library(options)
        return
    with TemporaryDirectory(prefix="abc-key-derivation-c-") as temporary:
        library = build(Path(temporary), options)
        # Closing the child releases the loaded library on Windows before cleanup.
        args = ["--benchmark"] if options.benchmark else [str(options.fixture.resolve())]
        subprocess.run([sys.executable, "-B", str(__file__), "--library", str(library), *args], check=True)


if __name__ == "__main__":
    main()
