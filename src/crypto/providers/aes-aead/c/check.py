"""Replay the shared AES-AEAD vectors with the C or C++ entry point."""

import argparse
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
NATIVE = runpy.run_path(str(HERE.parents[1] / "extended/c/check.py"))
SUPPORT = NATIVE["SUPPORT"]


def exercise(options, directory):
    includes, libraries = NATIVE["development_flags"](options, directory)
    flags = ["-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", *includes]
    if options.ubsan:
        flags += ["-fsanitize=undefined", "-fsanitize-trap=undefined"]
    runner = directory / ("vectors.exe" if sys.platform == "win32" else "vectors")
    source = str(HERE / "aes_aead.c")
    if options.language == "c":
        SUPPORT["run"](["clang", "-std=c11", *flags, source, str(HERE / "vectors.c"),
                        *libraries, "-o", str(runner)], cwd=directory)
    else:
        bridge = directory / "provider.o"
        SUPPORT["run"](["clang", "-std=c11", *flags, "-c", source, "-o", str(bridge)], cwd=directory)
        cpp = HERE.parent / "cpp"
        SUPPORT["run"](["clang++", "-std=c++20", *flags, str(cpp / "aes_aead.cpp"),
                        str(cpp / "vectors.cpp"), str(bridge), *libraries, "-o", str(runner)], cwd=directory)
    print(SUPPORT["run"]([str(runner), str(options.fixture.resolve())], cwd=directory))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp"), default="c")
    parser.add_argument("--fixture", type=Path, default=HERE.parent / "vectors.txt")
    SUPPORT["options"](parser)
    options = parser.parse_args()
    with TemporaryDirectory(prefix="abc-aes-aead-native-") as temporary:
        exercise(options, Path(temporary))


if __name__ == "__main__":
    main()
