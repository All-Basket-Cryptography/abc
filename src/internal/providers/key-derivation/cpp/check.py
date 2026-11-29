"""Build the C++ KDF entry points and exercise them from a separate consumer."""

import argparse
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CRYPTO = HERE.parents[3] / "crypto"
NATIVE = runpy.run_path(str(HERE.parents[1] / "extended/c/check.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--benchmark", action="store_true")
    NATIVE["SUPPORT"]["options"](parser)
    args = parser.parse_args()

    with TemporaryDirectory(prefix="abc-kdf-cpp-") as temporary:
        scratch = Path(temporary)
        includes, libraries = NATIVE["development_flags"](args, scratch)
        executable = scratch / ("key-derivation-kat.exe" if sys.platform == "win32" else "key-derivation-kat")
        flags = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-O3", *includes]
        if args.ubsan:
            flags += ["-fsanitize=undefined", "-fsanitize-trap=undefined"]
        compiler = os.environ.get("CXX", "clang++")
        subprocess.run([compiler, *flags, "-I", str(CRYPTO), str(HERE / "key_derivation.cpp"),
                        str(HERE / "vectors.cpp"), str(HERE.parents[1] / "sponge/cpp/sponge.cpp"),
                        str(CRYPTO / "hash/keccak-p1600/impl/cpp/keccak_p1600.cpp"),
                        *libraries, "-o", str(executable)], check=True, cwd=scratch)
        subprocess.run([str(executable), "--benchmark" if args.benchmark else str(args.fixture.resolve())],
                       check=True, cwd=scratch)


if __name__ == "__main__":
    main()
