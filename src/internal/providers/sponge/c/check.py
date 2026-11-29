"""Run the public C sponge APIs against shared vectors or benchmark them."""
import argparse
import ctypes as c
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[3]
PROFILES = (
    "cshake128",
    "cshake256",
    "kmac128",
    "kmacxof128",
    "kmac256",
    "kmacxof256",
    "tuplehash128",
    "tuplehashxof128",
    "tuplehash256",
    "tuplehashxof256",
    "parallelhash128",
    "parallelhashxof128",
    "parallelhash256",
    "parallelhashxof256",
    "turboshake128",
    "turboshake256",
    "kt128",
    "kt256",
    "ascon-hash256",
    "ascon-xof128",
)


class Bytes(c.Structure):
    _fields_ = [("data", c.c_char_p), ("size", c.c_size_t)]


class Inputs(c.Structure):
    _fields_ = [
        ("message", Bytes), ("name", Bytes), ("custom", Bytes), ("key", Bytes),
        ("tuple", c.POINTER(Bytes)), ("tuple_len", c.c_size_t),
        ("block_size", c.c_size_t), ("domain", c.c_uint8),
    ]


def inputs(message, name, custom, key, tuple_items, block_size, domain):
    view = lambda data: Bytes(data, len(data))
    values = (Bytes * len(tuple_items))(*(view(data) for data in tuple_items))
    return Inputs(view(message), view(name), view(custom), view(key),
                  values, len(values), block_size, domain)


def run_vectors(run, fixture):
    count = 0
    for line, row in enumerate(fixture.read_text(encoding="ascii").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        profile, message, name, custom, key, tuple_field, block_size, domain, out_len, expect = row.split("|")
        byte_fields = [bytes.fromhex(field) for field in (message, name, custom, key)]
        tuple_items = [] if tuple_field == "-" else [bytes.fromhex(item) for item in tuple_field.split(",")]
        vector = inputs(*byte_fields, tuple_items, int(block_size), int(domain))
        fill = bytes([0xa5]) * int(out_len)
        output = (c.c_uint8 * len(fill)).from_buffer_copy(fill)
        status = run(PROFILES.index(profile), c.byref(vector), output, len(output), 1)
        if expect == "!":
            if status != 1 or bytes(output) != fill:
                raise ValueError(f"line {line} {profile}: expected rejection with unchanged output")
        elif status or bytes(output) != bytes.fromhex(expect):
            raise ValueError(f"line {line} {profile}: got {bytes(output).hex()} (status {status}), want {expect}")
        count += 1
    if not count:
        raise ValueError("fixture has no vectors")
    print(f"passed {count} vectors")


def benchmark(run):
    print("profile,size,repetitions,elapsed_ns")
    for index, profile in enumerate(PROFILES):
        for size in (64, 4096, 65536):
            message = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
            vector = inputs(message, b"", b"ABC benchmark", bytes([0xa5]) * 32, [message], 8192, 0x1f)
            output = (c.c_uint8 * 32)()
            repetitions = 1
            while True:
                before = perf_counter_ns()
                status = run(index, c.byref(vector), output, len(output), repetitions)
                elapsed = perf_counter_ns() - before
                if status:
                    raise RuntimeError(f"{profile} rejected benchmark inputs")
                if elapsed >= 25_000_000:
                    print(f"{profile},{size},{repetitions},{elapsed}")
                    break
                repetitions *= 2


def run_library(options):
    library = c.CDLL(str(options.library))
    run = library.abc_sponge_vectors
    run.argtypes = (c.c_size_t, c.POINTER(Inputs), c.POINTER(c.c_uint8), c.c_size_t, c.c_size_t)
    run.restype = c.c_int
    if options.benchmark:
        benchmark(run)
    else:
        run_vectors(run, options.fixture)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, nargs="?", default=HERE.parent / "vectors.txt")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--ubsan", action="store_true")
    parser.add_argument("--library", type=Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.library is not None:
        run_library(options)
        return
    with TemporaryDirectory(prefix="abc-sponge-c-") as temporary:
        library = Path(temporary) / ("vectors.dll" if sys.platform == "win32" else "vectors.so")
        keccak = SOURCE / "crypto/hash/keccak-p1600/impl/c/abc_keccak_p1600_c.c"
        shared = ["-shared"] if sys.platform == "win32" else ["-fPIC", "-shared"]
        command = ["clang", "-std=c11", "-O3", *shared, "-I", SOURCE,
                   HERE / "sponge.c", HERE / "vectors.c", keccak, "-o", library]
        if options.ubsan:
            command[2:2] = ["-fsanitize=undefined", "-fsanitize-trap=undefined"]
        subprocess.run(command, cwd=temporary, stdout=sys.stderr, check=True)
        # Closing the child releases the DLL before TemporaryDirectory removes it on Windows.
        args = ["--benchmark"] if options.benchmark else [str(options.fixture.resolve())]
        subprocess.run([sys.executable, "-B", str(__file__), "--library", library, *args], check=True)


if __name__ == "__main__":
    main()
