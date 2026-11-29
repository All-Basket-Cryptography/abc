"""Run the public C, C++ and Swift signature-verification SDKs."""

import argparse
from contextlib import contextmanager
import ctypes
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .aes_modes_native import Input, command, openssl_flags, openssl_library
from .extended import ROOT


PROVIDER = ROOT / "src/internal/providers/signature-verification"
PROFILES = (
    "rsa2048-pkcs1-sha256", "rsa2048-pkcs1-sha384", "rsa2048-pkcs1-sha512",
    "rsa2048-pss-sha256", "rsa2048-pss-sha384", "rsa2048-pss-sha512",
    "rsa3072-pkcs1-sha256", "rsa3072-pkcs1-sha384", "rsa3072-pkcs1-sha512",
    "rsa3072-pss-sha256", "rsa3072-pss-sha384", "rsa3072-pss-sha512",
    "rsa4096-pkcs1-sha256", "rsa4096-pss-sha512", "ecdsa-p384-sha256",
    "ecdsa-p384-sha384", "ecdsa-p384-sha512", "ecdsa-p521-sha512",
    "ecdsa-secp256k1-sha256", "ecdsa-p256-sha384",
)
PROFILE_IDS = {name: profile for profile, name in enumerate(PROFILES, start=1)}
WORKLOAD_SIZES = (16, 256, 4096)
OPENSSL_SYMBOLS = """
BN_bin2bn BN_free BN_is_zero BN_new BN_set_word ECDSA_SIG_free ECDSA_SIG_new ECDSA_SIG_set0
ERR_clear_error ERR_pop_to_mark ERR_set_mark EVP_DigestVerify EVP_DigestVerifyInit_ex
EVP_MD_CTX_free EVP_MD_CTX_new
EVP_PKEY_CTX_free EVP_PKEY_CTX_new_from_name EVP_PKEY_CTX_new_from_pkey
EVP_PKEY_CTX_set_rsa_mgf1_md_name EVP_PKEY_CTX_set_rsa_padding EVP_PKEY_CTX_set_rsa_pss_saltlen
EVP_PKEY_free EVP_PKEY_fromdata EVP_PKEY_fromdata_init EVP_PKEY_public_check
i2d_ECDSA_SIG OSSL_PARAM_BLD_free OSSL_PARAM_BLD_new OSSL_PARAM_BLD_push_BN
OSSL_PARAM_BLD_push_octet_string OSSL_PARAM_BLD_push_utf8_string OSSL_PARAM_BLD_to_param
OSSL_PARAM_free
""".split()


def write_bridge(directory, cpp):
    includes = []
    cases = []
    for profile, name in enumerate(PROFILES, start=1):
        snake = name.replace("-", "_")
        header = f"cpp/{snake}.hpp" if cpp else f"c/{snake}.h"
        includes.append(f'#include "signature/{name}/impl/{header}"')
        call = (
            f"abc::{snake}::verify(view(key), view(message), view(signature))" if cpp
            else f"abc_{snake}_verify(key, message, signature)"
        )
        cases.append(f"    case {profile}: return {call};")
    bridge = directory / ("bridge.cpp" if cpp else "bridge.c")
    helpers = """
static abc::signature_verification::View view(abc_signature_verification_input input) {
    return {input.data, input.len};
}
""" if cpp else ""
    bridge.write_text(
        "\n".join(includes) + "\n" + helpers + """
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

static int invoke(int profile, abc_signature_verification_input key,
                  abc_signature_verification_input message, abc_signature_verification_input signature)
{
    switch (profile) {
""" + "\n".join(cases) + """
    default: return 0;
    }
}

""" + ('extern "C" ' if cpp else "") + """
EXPORT int abc_signature_verification_test(int profile, abc_signature_verification_input key,
    abc_signature_verification_input message, abc_signature_verification_input signature,
    size_t repetitions)
{
    for (size_t i = 0; i < repetitions; ++i) {
        if (invoke(profile, key, message, signature) != 1) {
            return 0;
        }
    }
    return 1;
}
""",
        encoding="utf-8",
    )
    return bridge


@contextmanager
def build_native(directory, options):
    cpp = options.language == "cpp"
    bridge = write_bridge(directory, cpp)
    cflags, libraries = openssl_flags(directory, OPENSSL_SYMBOLS, copy_dll=False)
    flags = ["-O3", "-Wall", "-Wextra", "-I", str(ROOT / "src/crypto"), *cflags]
    if sys.platform != "win32":
        flags.append("-fPIC")
    if options.ubsan:
        flags.extend(["-fsanitize=undefined", "-fsanitize-trap=undefined"])
    source = PROVIDER / "c/signature_verification.c"
    binary = directory / ("checks.dll" if sys.platform == "win32" else "checks.so")
    if cpp:
        compiled = directory / "signature_verification.o"
        command(["clang", "-std=c11", *flags, "-c", str(source), "-o", str(compiled)])
        command(["clang++", "-std=c++20", "-shared", *flags, str(bridge), str(compiled),
                 *libraries, "-o", str(binary)])
    else:
        command(["clang", "-std=c11", "-shared", *flags, str(bridge), str(source),
                 *libraries, "-o", str(binary)])
    if sys.platform == "win32":
        # OpenSSL keeps its DLL loaded until process exit. Load it from its installed location.
        with os.add_dll_directory(str(openssl_library().resolve().parent)):
            library = ctypes.CDLL(str(binary))
    else:
        library = ctypes.CDLL(str(binary))
    run = library.abc_signature_verification_test
    run.argtypes = [ctypes.c_int, Input, Input, Input, ctypes.c_size_t]
    run.restype = ctypes.c_int
    try:
        yield run
    finally:
        if sys.platform == "win32":
            from _ctypes import FreeLibrary
            FreeLibrary(library._handle)


def read_vectors(path):
    for line_number, line in enumerate(path.read_text(encoding="ascii").splitlines(), start=1):
        if not line or line.startswith("#"):
            continue
        profile, key, message, signature, expected = line.split("|")
        profile_id = int(profile) if profile.isdecimal() else PROFILE_IDS[profile]
        if profile_id not in range(1, len(PROFILES) + 1) or expected not in ("0", "1"):
            raise ValueError(f"{path}:{line_number}: invalid profile or expected result")
        yield (line_number, profile_id, bytes.fromhex(key), bytes.fromhex(message),
               bytes.fromhex(signature), expected == "1")


def native_arguments(profile, key, message, signature):
    return (profile, *(Input(value, len(value)) for value in (key, message, signature)))


def check_native(run, path):
    seen = set()
    count = 0
    for line, profile, key, message, signature, expected in read_vectors(path):
        result = run(*native_arguments(profile, key, message, signature), 1)
        if result != int(expected):
            raise AssertionError(f"{path}:{line}: {PROFILES[profile - 1]} expected {expected}")
        seen.add((profile, expected))
        count += 1
    if len(seen) != 2 * len(PROFILES):
        raise AssertionError("expected positive and negative fixtures for every profile")
    print(f"passed {count} vectors across {len(PROFILES)} signature-verification profiles")


def benchmark_native(run, path):
    vectors = {
        (profile, len(message)): native_arguments(profile, key, message, signature)
        for _, profile, key, message, signature, expected in read_vectors(path)
        if expected and len(message) in WORKLOAD_SIZES
    }
    print("profile,workload_size,repetitions,elapsed_ns")
    for profile, name in enumerate(PROFILES, start=1):
        for size in WORKLOAD_SIZES:
            args = vectors[profile, size]
            repetitions = 1
            while True:
                start = perf_counter_ns()
                if run(*args, repetitions) != 1:
                    raise AssertionError(f"{name}: valid benchmark fixture rejected")
                elapsed = perf_counter_ns() - start
                if elapsed >= 25_000_000:
                    break
                repetitions *= 2
            print(f"{name},{size},{repetitions},{elapsed}")


def swift_consumer(directory, options):
    dependencies = []
    imports = []
    cases = []
    for profile, name in enumerate(PROFILES, start=1):
        enum = "".join(part.capitalize() for part in name.split("-"))
        dependencies.append(f'.product(name: "Abc{enum}", package: "crypto")')
        imports.append(f"import Abc{enum}")
        cases.append(f"case {profile}: return {enum}.verify(publicKey: key, message: input, signature: signature)")

    source = directory / "Sources/SignatureVerificationConsumer"
    source.mkdir(parents=True)
    (directory / "Package.swift").write_text(
        '// swift-tools-version: 6.1\nimport PackageDescription\n'
        'let package = Package(name: "SignatureVerificationConsumer", platforms: [.macOS(.v13)],\n'
        f'dependencies: [.package(path: {json.dumps((ROOT / "src/crypto").as_posix())})],\n'
        'targets: [.executableTarget(name: "SignatureVerificationConsumer", dependencies: [\n'
        + ",\n".join(dependencies) + '])])\n', encoding="utf-8",
    )
    (source / "main.swift").write_text(
        "\n".join(imports) + "\nimport Foundation\nimport Dispatch\n"
        + "let names = " + json.dumps(PROFILES) + "\n"
        + 'func evaluate(_ id: Int, _ key: [UInt8], _ input: [UInt8], _ signature: [UInt8]) -> Bool {\n'
        + "switch id {\n" + "\n".join(cases) + "\ndefault: return false\n}}\n"
        + SWIFT_MAIN, encoding="utf-8",
    )
    command_line = ["swift", "run", "--package-path", str(directory), "--scratch-path", str(directory / "build"),
                    "--configuration", "release", "SignatureVerificationConsumer", str(options.vectors.resolve())]
    if options.benchmark:
        command_line.append("--benchmark")
    print(command(command_line))


SWIFT_MAIN = r"""
enum Failure: Error { case fixture, vector(Int), benchmark(Int, Int) }

func bytes(_ value: Substring) throws -> [UInt8] {
    let ascii = Array(value.utf8)
    guard ascii.count.isMultiple(of: 2) else { throw Failure.fixture }
    func nibble(_ byte: UInt8) throws -> UInt8 {
        switch byte {
        case 48...57: return byte - 48
        case 65...70: return byte - 55
        case 97...102: return byte - 87
        default: throw Failure.fixture
        }
    }
    return try stride(from: 0, to: ascii.count, by: 2).map {
        try (nibble(ascii[$0]) << 4) | nibble(ascii[$0 + 1])
    }
}

struct Fixture {
    let line: Int
    let profile: Int
    let key: [UInt8]
    let message: [UInt8]
    let signature: [UInt8]
    let expected: Bool

    func verify() -> Bool {
        evaluate(profile, key, message, signature)
    }
}

let corpus = try String(contentsOfFile: CommandLine.arguments[1], encoding: .ascii)
let fixtures: [Fixture] = try corpus.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
    .enumerated().compactMap { index, row in
        guard !row.isEmpty, !row.hasPrefix("#") else { return nil }
        let fields = row.split(separator: "|", omittingEmptySubsequences: false)
        guard fields.count == 5,
              let id = Int(fields[0]) ?? names.firstIndex(of: String(fields[0])).map({ $0 + 1 }),
              (1...names.count).contains(id),
              fields[4] == "0" || fields[4] == "1" else { throw Failure.fixture }
        return try Fixture(line: index + 1, profile: id, key: bytes(fields[1]), message: bytes(fields[2]),
                           signature: bytes(fields[3]), expected: fields[4] == "1")
    }
if CommandLine.arguments.last == "--benchmark" {
    print("profile,workload_size,repetitions,elapsed_ns")
    for (offset, name) in names.enumerated() {
        let id = offset + 1
        for size in [16, 256, 4096] {
            guard let fixture = fixtures.last(where: {
                $0.profile == id && $0.message.count == size && $0.expected
            }) else { throw Failure.benchmark(id, size) }
            var repetitions = 1
            while true {
                let start = DispatchTime.now().uptimeNanoseconds
                for _ in 0..<repetitions {
                    guard fixture.verify() else { throw Failure.benchmark(id, size) }
                }
                let elapsed = DispatchTime.now().uptimeNanoseconds - start
                if elapsed >= 25_000_000 {
                    print("\(name),\(size),\(repetitions),\(elapsed)")
                    break
                }
                repetitions *= 2
            }
        }
    }
} else {
    var positive: Set<Int> = []
    var negative: Set<Int> = []
    for fixture in fixtures {
        guard fixture.verify() == fixture.expected else { throw Failure.vector(fixture.line) }
        if fixture.expected { positive.insert(fixture.profile) } else { negative.insert(fixture.profile) }
    }
    guard positive.count == names.count, negative.count == names.count else { throw Failure.fixture }
    print("passed \(fixtures.count) vectors across \(names.count) signature-verification profiles")
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp", "swift"), required=True)
    parser.add_argument("--vectors", type=Path, required=True)
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--ubsan", action="store_true")
    options = parser.parse_args()
    if options.ubsan and (options.language == "swift" or options.benchmark):
        parser.error("--ubsan is for C and C++ replay")

    with TemporaryDirectory(prefix=f"abc-signature-{options.language}-") as temp:
        directory = Path(temp)
        if options.language == "swift":
            swift_consumer(directory, options)
        else:
            with build_native(directory, options) as run:
                if options.benchmark:
                    benchmark_native(run, options.vectors)
                else:
                    check_native(run, options.vectors)


if __name__ == "__main__":
    main()
