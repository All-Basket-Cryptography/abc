"""Build the public OpenSSL C verifier once per fuzz campaign."""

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
    from tools.compatibility.portfolio.signature_verification_native import build_native, openssl_library

    output = options.output.resolve()
    with build_native(output, SimpleNamespace(language="c", ubsan=True)):
        library = openssl_library() if sys.platform == "win32" else output / "checks.so"
        version = ctypes.CDLL(str(library)).OpenSSL_version
        version.argtypes = [ctypes.c_int]
        version.restype = ctypes.c_char_p
        print(version(0).decode("ascii"))


if __name__ == "__main__":
    main()
