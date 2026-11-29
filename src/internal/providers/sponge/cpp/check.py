"""Compile and run C++ sponge profile entry points."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CRYPTO = HERE.parents[3] / "crypto"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", nargs="?", type=Path, default=HERE.parent / "vectors.txt")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--ubsan", action="store_true")
    args = parser.parse_args()

    with TemporaryDirectory(prefix="abc-sponge-cpp-") as temporary:
        executable = Path(temporary) / ("sponge-kat.exe" if sys.platform == "win32" else "sponge-kat")
        flags = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-O3"]
        if args.ubsan:
            flags += ["-fsanitize=undefined", "-fsanitize-trap=undefined"]
        compiler = os.environ.get("CXX", "clang++")
        subprocess.run([compiler, *flags, "-I", str(CRYPTO), str(HERE / "sponge.cpp"),
                        str(HERE / "vectors.cpp"),
                        str(CRYPTO / "hash/keccak-p1600/impl/cpp/keccak_p1600.cpp"),
                        "-o", str(executable)], check=True)
        subprocess.run([str(executable), "--benchmark" if args.benchmark else str(args.fixture.resolve())],
                       check=True)


if __name__ == "__main__":
    main()
