"""Replay and benchmark 21 AES cipher and GMAC profiles through the public native SDKs."""

import argparse
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .aes_modes_native import Input, Output, command, openssl_flags, openssl_library
from .extended import ROOT


PROVIDER = ROOT / "src/internal/providers/aes-mode-extensions"
PROFILES = tuple(
    f"aes{bits}-{mode}"
    for mode in ("cfb8", "cfb128", "ofb", "cbc-cs1", "cbc-cs2", "cbc-cs3", "gmac")
    for bits in (128, 192, 256)
)
IDS = {name: index for index, name in enumerate(PROFILES, 1)}
OPERATIONS = ("seal", "open", "authenticate", "verify")
SEAL, OPEN, AUTHENTICATE, VERIFY = range(4)
OK, INVALID, REJECTED = range(3)
OPENSSL_SYMBOLS = """
CRYPTO_clear_free CRYPTO_malloc CRYPTO_memcmp OPENSSL_cleanse OpenSSL_version
EVP_CIPHER_CTX_free EVP_CIPHER_CTX_new EVP_CIPHER_CTX_set_padding EVP_CIPHER_fetch EVP_CIPHER_free
EVP_CipherInit_ex2 EVP_CipherUpdate EVP_CipherFinal_ex
EVP_MAC_fetch EVP_MAC_free EVP_MAC_CTX_new EVP_MAC_CTX_free EVP_MAC_init EVP_MAC_update EVP_MAC_final
OSSL_PARAM_construct_utf8_string OSSL_PARAM_construct_octet_string OSSL_PARAM_construct_end
""".split()


def names(name):
    return name.replace("-", "_"), "".join(part.capitalize() for part in name.split("-"))


def is_gmac(profile):
    return profile >= 19


def sdk_operations(profile):
    return (AUTHENTICATE, VERIFY) if is_gmac(profile) else (SEAL, OPEN)


def workloads(profile):
    return (17, 257, 4097) if 10 <= profile <= 18 else (16, 256, 4096)


def write_bridge(directory, cpp):
    includes, cases = [], []
    for profile, name in enumerate(PROFILES, 1):
        snake, _ = names(name)
        area = "mac" if is_gmac(profile) else "cipher"
        header = f"cpp/{snake}.hpp" if cpp else f"c/{snake}.h"
        includes.append(f'#include "{area}/{name}/impl/{header}"')
        for operation in sdk_operations(profile):
            action = OPERATIONS[operation]
            if cpp:
                target = f"abc::{snake}::{action}"
                args = "to_view(key), to_view(iv), to_view(input)"
                call = (f"return {target}({args}, to_view(tag)) ? 0 : 2;"
                        if operation == VERIFY else f"return store({target}({args}), out, written);")
            else:
                target = f"abc_{snake}_{action}"
                args = "key, iv, input, tag" if operation == VERIFY else "key, iv, input, out, written"
                call = f"return {target}({args});"
            cases.append(f"    case {profile * 4 + operation}: {call}")
    helpers = r"""
#include <stdexcept>
#include <cstring>
using namespace abc::aes_mode_extensions;

static View to_view(abc_aes_mode_extensions_input input)
{
    return View(input.data, input.len);
}

static int store(const Bytes &result, abc_aes_mode_extensions_output out, size_t *written)
{
    if (result.size() > out.len) return 1;
    if (!result.empty()) std::memcpy(out.data, result.data(), result.size());
    *written = result.size();
    return 0;
}
""" if cpp else ""
    call = ("        try { status = dispatch(profile, operation, key, iv, input, tag, out, written); }\n"
            "        catch (const std::invalid_argument &) { return 1; }\n"
            "        catch (...) { return 3; }"
            if cpp else "        status = dispatch(profile, operation, key, iv, input, tag, out, written);")
    bridge = directory / ("bridge.cpp" if cpp else "bridge.c")
    bridge.write_text(
        "\n".join(includes) + "\n" + helpers + r"""
static int dispatch(int profile, int operation, abc_aes_mode_extensions_input key,
    abc_aes_mode_extensions_input iv, abc_aes_mode_extensions_input input,
    abc_aes_mode_extensions_input tag, abc_aes_mode_extensions_output out, size_t *written)
{
    switch (profile * 4 + operation) {
""" + "\n".join(cases) + r"""
    default: return 1;
    }
}

#ifdef _WIN32
#define ABC_EXPORT __declspec(dllexport)
#else
#define ABC_EXPORT
#endif
#ifdef __cplusplus
extern "C"
#endif
ABC_EXPORT int abc_aes_mode_extensions_test(int profile, int operation,
    abc_aes_mode_extensions_input key, abc_aes_mode_extensions_input iv,
    abc_aes_mode_extensions_input input, abc_aes_mode_extensions_input tag,
    abc_aes_mode_extensions_output out, size_t *written, size_t repetitions)
{
    for (size_t iteration = 0; iteration < repetitions; ++iteration) {
        int status;
""" + call + r"""
        if (status != 0) return status;
    }
    return 0;
}
""", encoding="utf-8",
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
    source = PROVIDER / "c/aes_mode_extensions.c"
    binary = directory / ("checks.dll" if sys.platform == "win32" else "checks.so")
    if cpp:
        compiled = directory / "aes_mode_extensions.o"
        command(["clang", "-std=c11", *flags, "-c", str(source), "-o", str(compiled)])
        command(["clang++", "-std=c++20", "-shared", *flags, str(bridge), str(compiled),
                 str(PROVIDER / "cpp/aes_mode_extensions.cpp"), *libraries, "-o", str(binary)])
    else:
        command(["clang", "-std=c11", "-shared", *flags, str(bridge), str(source),
                 *libraries, "-o", str(binary)])

    if sys.platform == "win32":
        with os.add_dll_directory(str(openssl_library().resolve().parent)):
            library = ctypes.CDLL(str(binary))
    else:
        library = ctypes.CDLL(str(binary))
    call = library.abc_aes_mode_extensions_test
    call.argtypes = [ctypes.c_int, ctypes.c_int, Input, Input, Input, Input, Output,
                     ctypes.POINTER(ctypes.c_size_t), ctypes.c_size_t]
    call.restype = ctypes.c_int
    try:
        yield call
    finally:
        if sys.platform == "win32":
            from _ctypes import FreeLibrary

            FreeLibrary(library._handle)


def fixture_rows(path):
    for line, row in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        profile, key, iv, source, target = row.split("|")
        identifier = int(profile) if profile.isdecimal() else IDS[profile]
        if not 1 <= identifier <= len(PROFILES):
            raise ValueError(f"{path}:{line}: invalid profile")
        yield (line, identifier, bytes.fromhex(key), bytes.fromhex(iv), bytes.fromhex(source),
               None if target == "-" else bytes.fromhex(target))


def check_call(call, profile, operation, key, iv, source, tag=b"", *, status=OK, expected=None, capacity=None):
    if capacity is None:
        capacity = 0 if operation == VERIFY else 16 if operation == AUTHENTICATE else len(source)
    sentinel = 0xA5
    buffer = (ctypes.c_ubyte * (capacity + 8))(*([sentinel] * (capacity + 8)))
    unset = ctypes.c_size_t(-1).value
    written = ctypes.c_size_t(unset)
    inputs = [Input(value, len(value)) for value in (key, iv, source, tag)]
    actual = call(profile, operation, *inputs, Output(ctypes.addressof(buffer), capacity),
                  ctypes.byref(written), 1)
    if actual != status:
        raise AssertionError(f"{PROFILES[profile - 1]} {OPERATIONS[operation]}: status {actual}, expected {status}")
    size = len(expected) if expected is not None else 0
    if size > capacity or written.value != (size if expected is not None else unset):
        raise AssertionError(f"{PROFILES[profile - 1]} {OPERATIONS[operation]}: wrong output length")
    if bytes(buffer[:size]) != (expected or b"") or any(b != sentinel for b in buffer[size:]):
        raise AssertionError(f"{PROFILES[profile - 1]} {OPERATIONS[operation]}: output mismatch or changed guard")


def check_native(call, path):
    count = 0
    samples = {}
    for line, profile, key, iv, source, target in fixture_rows(path):
        try:
            if is_gmac(profile):
                if target is None:
                    check_call(call, profile, AUTHENTICATE, key, iv, source, status=INVALID)
                    check_call(call, profile, VERIFY, key, iv, source, bytes(16), status=REJECTED)
                else:
                    check_call(call, profile, AUTHENTICATE, key, iv, source, expected=target)
                    check_call(call, profile, VERIFY, key, iv, source, target)
                    check_call(call, profile, VERIFY, key, iv, source,
                               target[:-1] + bytes([target[-1] ^ 1]), status=REJECTED)
            elif target is None:
                check_call(call, profile, SEAL, key, iv, source, status=INVALID)
                check_call(call, profile, OPEN, key, iv, source, status=INVALID)
            else:
                check_call(call, profile, SEAL, key, iv, source, expected=target)
                check_call(call, profile, OPEN, key, iv, target, expected=source)
            if target is not None and (profile not in samples or len(source) > len(samples[profile][2])):
                samples[profile] = (key, iv, source, target)
        except AssertionError as error:
            raise AssertionError(f"{path}:{line}: {error}") from error
        count += 1

    if len(samples) != len(PROFILES):
        raise AssertionError(f"expected positive fixtures for {len(PROFILES)} profiles, got {len(samples)}")
    for profile, (key, iv, source, target) in samples.items():
        for op in sdk_operations(profile):
            data = target if op == OPEN else source
            tag = target if op == VERIFY else b""
            reject = REJECTED if op == VERIFY else INVALID
            check_call(call, profile, op, key[:-1], iv, data, tag, status=reject)
            check_call(call, profile, op, key, iv[:-1], data, tag, status=reject)
            if op == VERIFY:
                check_call(call, profile, op, key, iv, data, tag[:-1], status=reject)
            elif len(target) > 0:
                check_call(call, profile, op, key, iv, data, capacity=len(target) - 1, status=INVALID)
    print(f"passed {count} vectors across {len(PROFILES)} AES mode extension profiles")


def benchmark_native(call, path):
    samples = {}
    for _, profile, key, iv, source, target in fixture_rows(path):
        if target is not None and len(source) in workloads(profile):
            samples.setdefault((profile, len(source)), (key, iv, source, target))

    print("profile,operation,workload_size,repetitions,elapsed_ns")
    for profile, name in enumerate(PROFILES, 1):
        first, second = sdk_operations(profile)
        for size in workloads(profile):
            key, iv, source, target = samples[profile, size]
            capacity = 16 if first == AUTHENTICATE else size
            buffer = (ctypes.c_ubyte * capacity)()
            written = ctypes.c_size_t()
            output = Output(ctypes.addressof(buffer), capacity)
            key_arg, iv_arg, source_arg = (Input(value, len(value)) for value in (key, iv, source))
            empty = Input(b"", 0)
            target_arg = Input(target, len(target))
            for operation, data, tag, expected in (
                (first, source_arg, empty, target),
                (second, target_arg, empty, source) if second == OPEN
                else (second, source_arg, target_arg, None),
            ):
                repetitions = 1
                while True:
                    start = perf_counter_ns()
                    status = call(profile, operation, key_arg, iv_arg, data, tag,
                                  output, ctypes.byref(written), repetitions)
                    elapsed = perf_counter_ns() - start
                    if status != OK:
                        raise AssertionError(f"{name} {OPERATIONS[operation]}: benchmark failed")
                    if expected is not None and (written.value != len(expected) or
                                                 bytes(buffer[:written.value]) != expected):
                        raise AssertionError(f"{name} {OPERATIONS[operation]}: wrong benchmark output")
                    if elapsed >= 25_000_000:
                        break
                    repetitions *= 2
                print(f"{name},{OPERATIONS[operation]},{size},{repetitions},{elapsed}")


def swift_consumer(directory, options):
    products, imports, cipher_cases, mac_cases, verify_cases = [], [], [], [], []
    for profile, name in enumerate(PROFILES, 1):
        _, leaf = names(name)
        products.append(f'.product(name: "Abc{leaf}", package: "crypto")')
        imports.append(f"import Abc{leaf}")
        if is_gmac(profile):
            mac_cases.append(f"case {profile}: return try {leaf}.authenticate(key: key, nonce: iv, aad: input)")
            verify_cases.append(f"case {profile}: return try {leaf}.verify(key: key, nonce: iv, aad: input, tag: tag)")
        else:
            cipher_cases.append(
                f"case {profile}:\n"
                f"    if opening {{ return try {leaf}.open(key: key, iv: iv, input: input) }}\n"
                f"    return try {leaf}.seal(key: key, iv: iv, input: input)"
            )

    consumer = "AesModeExtensionsConsumer"
    source = directory / "Sources" / consumer
    source.mkdir(parents=True)
    (directory / "Package.swift").write_text(
        '// swift-tools-version: 6.1\nimport PackageDescription\n'
        f'let package = Package(name: "{consumer}", platforms: [.macOS(.v13)],\n'
        f'dependencies: [.package(path: {json.dumps((ROOT / "src/crypto").as_posix())})],\n'
        f'targets: [.executableTarget(name: "{consumer}", dependencies: [\n'
        + ",\n".join(products) + '])])\n', encoding="utf-8",
    )

    def swift_function(declaration, cases):
        return declaration + " {\nswitch profile {\n" + "\n".join(cases) + "\ndefault: throw Failure.fixture\n}}\n"

    (source / "main.swift").write_text(
        "\n".join(imports) + "\nimport Foundation\nimport Dispatch\n"
        + "let names = " + json.dumps(PROFILES) + "\n"
        + swift_function(
            "func crypt(_ profile: Int, _ opening: Bool, _ key: [UInt8], _ iv: [UInt8], _ input: [UInt8]) throws -> [UInt8]",
            cipher_cases,
        )
        + swift_function(
            "func authenticate(_ profile: Int, _ key: [UInt8], _ iv: [UInt8], _ input: [UInt8]) throws -> [UInt8]",
            mac_cases,
        )
        + swift_function(
            "func verify(_ profile: Int, _ key: [UInt8], _ iv: [UInt8], _ input: [UInt8], _ tag: [UInt8]) throws -> Bool",
            verify_cases,
        )
        + SWIFT_MAIN,
        encoding="utf-8",
    )
    command_line = ["swift", "run", "--package-path", str(directory), "--scratch-path", str(directory / "build"),
                    "--configuration", "release", consumer, str(options.vectors.resolve())]
    if options.benchmark:
        command_line.append("--benchmark")
    print(command(command_line))


SWIFT_MAIN = r"""
enum Failure: Error { case fixture, vector(Int), rejected, benchmark }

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

func rejects(_ attempt: () throws -> [UInt8]) throws {
    do { _ = try attempt() } catch { return }
    throw Failure.rejected
}

struct Fixture {
    let line: Int
    let profile: Int
    let key: [UInt8]
    let iv: [UInt8]
    let source: [UInt8]
    let target: [UInt8]?
}

func fixtures(_ path: String) throws -> [Fixture] {
    let corpus = try String(contentsOfFile: path, encoding: .utf8)
    return try corpus.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated().compactMap { index, row in
        guard !row.isEmpty, !row.hasPrefix("#") else { return nil }
        let fields = row.split(separator: "|", omittingEmptySubsequences: false)
        guard fields.count == 5,
              let profile = Int(fields[0]) ?? names.firstIndex(of: String(fields[0])).map({ $0 + 1 }),
              (1...names.count).contains(profile) else { throw Failure.fixture }
        return try Fixture(line: index + 1, profile: profile, key: bytes(fields[1]), iv: bytes(fields[2]),
                           source: bytes(fields[3]), target: fields[4] == "-" ? nil : bytes(fields[4]))
    }
}

func check(_ path: String) throws {
    let cases = try fixtures(path)
    var seen: Set<Int> = []
    for test in cases {
        let (profile, key, iv, source) = (test.profile, test.key, test.iv, test.source)
        guard let target = test.target else {
            if profile >= 19 {
                try rejects { try authenticate(profile, key, iv, source) }
                guard try !verify(profile, key, iv, source, [UInt8](repeating: 0, count: 16)) else {
                    throw Failure.vector(test.line)
                }
            } else {
                try rejects { try crypt(profile, false, key, iv, source) }
                try rejects { try crypt(profile, true, key, iv, source) }
            }
            continue
        }
        let first = seen.insert(profile).inserted
        if profile >= 19 {
            guard !target.isEmpty,
                  try authenticate(profile, key, iv, source) == target,
                  try verify(profile, key, iv, source, target) else { throw Failure.vector(test.line) }
            var wrongTag = target
            wrongTag[wrongTag.count - 1] ^= 1
            guard try !verify(profile, key, iv, source, wrongTag) else { throw Failure.vector(test.line) }
            if first {
                try rejects { try authenticate(profile, Array(key.dropLast()), iv, source) }
                try rejects { try authenticate(profile, key, Array(iv.dropLast()), source) }
                guard try !verify(profile, Array(key.dropLast()), iv, source, target),
                      try !verify(profile, key, Array(iv.dropLast()), source, target),
                      try !verify(profile, key, iv, source, Array(target.dropLast())) else {
                    throw Failure.vector(test.line)
                }
            }
        } else {
            guard try crypt(profile, false, key, iv, source) == target,
                  try crypt(profile, true, key, iv, target) == source else { throw Failure.vector(test.line) }
            if first {
                for opening in [false, true] {
                    let input = opening ? target : source
                    try rejects { try crypt(profile, opening, Array(key.dropLast()), iv, input) }
                    try rejects { try crypt(profile, opening, key, Array(iv.dropLast()), input) }
                }
            }
        }
    }
    guard seen.count == names.count else { throw Failure.fixture }
    print("passed \(cases.count) vectors across \(names.count) AES mode extension profiles")
}

func measure(_ name: String, _ operation: String, _ size: Int, _ run: () throws -> Void) throws {
    var repetitions = 1
    while true {
        let start = DispatchTime.now().uptimeNanoseconds
        for _ in 0..<repetitions { try run() }
        let elapsed = DispatchTime.now().uptimeNanoseconds - start
        if elapsed >= 25_000_000 {
            print("\(name),\(operation),\(size),\(repetitions),\(elapsed)")
            return
        }
        repetitions *= 2
    }
}

func benchmark(_ path: String) throws {
    let cases = try fixtures(path)
    print("profile,operation,workload_size,repetitions,elapsed_ns")
    for (index, name) in names.enumerated() {
        let profile = index + 1
        let sizes = (10...18).contains(profile) ? [17, 257, 4097] : [16, 256, 4096]
        for size in sizes {
            guard let sample = cases.first(where: {
                $0.profile == profile && $0.source.count == size && $0.target != nil
            }), let target = sample.target else { throw Failure.benchmark }
            let (key, iv, source) = (sample.key, sample.iv, sample.source)
            var result: [UInt8] = []
            if profile >= 19 {
                try measure(name, "authenticate", size) { result = try authenticate(profile, key, iv, source) }
                guard result == target else { throw Failure.benchmark }
                try measure(name, "verify", size) {
                    guard try verify(profile, key, iv, source, target) else { throw Failure.benchmark }
                }
            } else {
                try measure(name, "seal", size) { result = try crypt(profile, false, key, iv, source) }
                guard result == target else { throw Failure.benchmark }
                try measure(name, "open", size) { result = try crypt(profile, true, key, iv, target) }
                guard result == source else { throw Failure.benchmark }
            }
        }
    }
}

if CommandLine.arguments.last == "--benchmark" {
    try benchmark(CommandLine.arguments[1])
} else {
    try check(CommandLine.arguments[1])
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
    with TemporaryDirectory(prefix=f"abc-aes-mode-extensions-{options.language}-") as location:
        directory = Path(location)
        if options.language == "swift":
            swift_consumer(directory, options)
        else:
            with build_native(directory, options) as call:
                if options.benchmark:
                    benchmark_native(call, options.vectors)
                else:
                    check_native(call, options.vectors)


if __name__ == "__main__":
    main()
