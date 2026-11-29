"""Compile the existing public C interop bridge for the differential fuzzer."""

import argparse
import ctypes
from pathlib import Path
import sys
from types import SimpleNamespace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
    from tools.compatibility.portfolio.interop_native import build_native

    output = options.output.resolve()
    build_native(output, SimpleNamespace(language="c", ubsan=True))
    binary = output / ("libcrypto-3-x64.dll" if sys.platform == "win32" else "checks.so")
    version = ctypes.CDLL(str(binary)).OpenSSL_version
    version.argtypes = [ctypes.c_int]
    version.restype = ctypes.c_char_p
    print(version(0).decode("ascii"))


if __name__ == "__main__":
    main()
