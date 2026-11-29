"""Build and exercise the C or C++ extended cryptographic provider."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy
import shlex
import shutil
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
SUPPORT = runpy.run_path(str(HERE.parents[2] / "kdf/argon2id/impl/c/openssl_support.py"))
SYMBOLS = """
CRYPTO_clear_free CRYPTO_malloc OPENSSL_cleanse OpenSSL_version
EVP_CIPHER_CTX_ctrl EVP_CIPHER_CTX_free EVP_CIPHER_CTX_new EVP_CIPHER_CTX_set_padding
EVP_CIPHER_fetch EVP_CIPHER_free EVP_CipherFinal_ex EVP_CipherInit_ex2 EVP_CipherUpdate
EVP_DigestFinalXOF EVP_DigestInit_ex2 EVP_DigestUpdate
EVP_MAC_CTX_dup EVP_MAC_CTX_free EVP_MAC_CTX_new EVP_MAC_fetch EVP_MAC_final EVP_MAC_free
EVP_MAC_init EVP_MAC_update EVP_MD_CTX_free EVP_MD_CTX_new EVP_MD_fetch EVP_MD_free
EVP_Q_digest EVP_Q_mac OSSL_PARAM_construct_end OSSL_PARAM_construct_utf8_string
PKCS5_PBKDF2_HMAC
""".split()


def development_flags(options, directory):
    if sys.platform != "win32":
        cflags = shlex.split(SUPPORT["run"](["pkg-config", "--cflags", "libcrypto"], cwd=directory))
        libs = shlex.split(SUPPORT["run"](["pkg-config", "--libs", "libcrypto"], cwd=directory))
        return cflags, libs

    if options.openssl_include is None:
        raise ValueError("Set ABC_OPENSSL_INCLUDE or provide --openssl-include")
    include = options.openssl_include.resolve()
    if not (include / "openssl/evp.h").is_file():
        raise ValueError(f"OpenSSL headers missing from {include}")
    dll = options.openssl_dll.resolve()
    fingerprint = sha256(dll.read_bytes()).hexdigest()
    if fingerprint != options.dll_sha256.lower():
        raise ValueError("The OpenSSL binary SHA-256 differs from the supplied pin")
    shutil.copyfile(dll, directory / "libcrypto-3-x64.dll")
    exports = directory / "crypto.def"
    exports.write_text("LIBRARY libcrypto-3-x64.dll\nEXPORTS\n" + "\n".join(SYMBOLS) + "\n", encoding="ascii")
    import_library = directory / "crypto.lib"
    SUPPORT["run"](["llvm-dlltool", "-m", "i386:x86-64", "-d", str(exports), "-l", str(import_library)],
                   cwd=directory)
    return ["-I", str(include), "-D_CRT_SECURE_NO_WARNINGS"], [str(import_library)]


def exercise(options, directory):
    includes, libraries = development_flags(options, directory)
    flags = ["-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", *includes]
    if options.ubsan:
        flags.extend(["-fsanitize=undefined", "-fsanitize-trap=undefined"])
    runner = directory / ("vectors.exe" if sys.platform == "win32" else "vectors")
    if options.language == "c":
        SUPPORT["run"](["clang", "-std=c11", *flags, str(HERE / "extended.c"), str(HERE / "vectors.c"),
                        *libraries, "-o", str(runner)], cwd=directory)
    else:
        bridge = directory / "extended.o"
        SUPPORT["run"](["clang", "-std=c11", *flags, "-c", str(HERE / "extended.c"), "-o", str(bridge)],
                       cwd=directory)
        cpp = HERE.parent / "cpp"
        SUPPORT["run"](["clang++", "-std=c++20", *flags, str(cpp / "extended.cpp"), str(cpp / "vectors.cpp"),
                        str(bridge), *libraries, "-o", str(runner)], cwd=directory)
    args = [str(runner), str(options.fixture.resolve())]
    if options.profile is not None:
        args.append(options.profile)
    print(SUPPORT["run"](args, cwd=directory))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp"), default="c")
    parser.add_argument("--profile", help="test only this profile")
    parser.add_argument("--fixture", type=Path, default=HERE.parent / "vectors.txt")
    SUPPORT["options"](parser)
    options = parser.parse_args()
    with TemporaryDirectory(prefix="abc-extended-native-") as temporary:
        exercise(options, Path(temporary))


if __name__ == "__main__":
    main()
