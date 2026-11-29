"""Exercise the native public interop SDKs and measure their one-shot calls."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .aes_modes_native import Input, Output, command
from .extended import ROOT


PROVIDER = ROOT / "src/internal/providers/interop"
FIXTURE = PROVIDER / "vectors.txt"
PROFILES = (
    "sha1", "sm3", "ripemd160", "keccak-256", "hmac-sha1", "hmac-sm3",
    "hmac-ripemd160", "hmac-sha224", "hmac-sha512-224", "hmac-sha512-256",
    "hmac-sha3-224", "hmac-sha3-384", "hotp-sha1", "totp-sha1", "totp-sha256",
    "totp-sha512", "pbkdf2-hmac-sha1", "hkdf-sha3-256", "hkdf-sha3-512", "hkdf-sm3",
)
WIDTHS = (20, 32, 20, 32, 20, 32, 20, 28, 28, 32, 28, 48)
OPENSSL_SYMBOLS = (
    "CRYPTO_clear_free CRYPTO_malloc EVP_MAC_CTX_free EVP_MAC_CTX_new EVP_MAC_fetch "
    "EVP_MAC_final EVP_MAC_free EVP_MAC_init EVP_MAC_update EVP_Q_digest EVP_sha1 "
    "OPENSSL_cleanse OpenSSL_version OSSL_PARAM_construct_end "
    "OSSL_PARAM_construct_utf8_string PKCS5_PBKDF2_HMAC"
).split()


def leaf(profile):
    name = PROFILES[profile - 1]
    category = "hash" if profile <= 4 else "mac" if profile <= 12 else "otp" if profile <= 16 else "kdf"
    return name, category, name.replace("-", "_"), "".join(part.capitalize() for part in name.split("-"))


def write_bridge(directory, cpp):
    includes = []
    cases = []
    for profile in range(1, len(PROFILES) + 1):
        name, category, snake, _ = leaf(profile)
        header = f"cpp/{snake}.hpp" if cpp else f"c/{snake}.h"
        includes.append(f'#include "{category}/{name}/impl/{header}"')
        prefix = f"abc::{snake}::" if cpp else f"abc_{snake}_"
        args = ("input", "key, input", "key, factor, size", "key, input, (uint32_t)factor", "key, input, context")
        slot = 0 if profile <= 4 else 1 if profile <= 12 else 2 if profile <= 16 else 3 if profile == 17 else 4
        operation = ("digest", "authenticate", "generate", "derive", "derive")[slot]
        values = args[slot]
        if cpp:
            for field in ("key", "input", "context"):
                values = values.replace(field, f"view({field})")
            if profile >= 17:
                values += ", output.len"
        else:
            values += ", output"
        result = f"{prefix}{operation}({values})"
        if cpp:
            result = f"copy({result}, output)"
        cases.append(f"        case {profile}: return {result};")

    bridge = directory / ("bridge.cpp" if cpp else "bridge.c")
    helpers = CPP_HELPERS if cpp else ""
    call = "invoke(profile, key, input, context, factor, size, output)"
    body = f"abc_interop_status status = {call};\n        if (status != ABC_INTEROP_OK) return status;"
    if cpp:
        body = (
            "try {\n            " + body + "\n"
            "        } catch (const std::invalid_argument &) { return ABC_INTEROP_INVALID; }\n"
            "          catch (...) { return ABC_INTEROP_PROVIDER_ERROR; }"
        )
    bridge.write_text(
        "\n".join(includes) + "\n#include <string.h>\n" + helpers
        + '#if defined(_WIN32)\n#define EXPORT __declspec(dllexport)\n#else\n#define EXPORT\n#endif\n'
        + """
static abc_interop_status invoke(int profile, abc_interop_input key, abc_interop_input input,
    abc_interop_input context, uint64_t factor, size_t size, abc_interop_output output) {
    switch (profile) {
""" + "\n".join(cases) + """
        default: return ABC_INTEROP_INVALID;
    }
}

""" + ('extern "C" ' if cpp else "") + """
EXPORT int abc_interop_test(int profile, abc_interop_input key, abc_interop_input input,
    abc_interop_input context, uint64_t factor, size_t size, abc_interop_output output, size_t repetitions) {
    for (size_t i = 0; i < repetitions; ++i) {
        """ + body + """
    }
    return ABC_INTEROP_OK;
}
""",
        encoding="utf-8",
    )
    return bridge


CPP_HELPERS = """
#include <stdexcept>

static abc::interop::View view(abc_interop_input input) {
    return {input.data, input.len};
}

static abc_interop_status copy(const abc::interop::Bytes &bytes, abc_interop_output output) {
    if (bytes.size() != output.len) return ABC_INTEROP_INVALID;
    if (output.len) memcpy(output.data, bytes.data(), output.len);
    return ABC_INTEROP_OK;
}
"""


def openssl_flags(directory):
    if sys.platform != "win32":
        return (
            shlex.split(command(["pkg-config", "--cflags", "libcrypto"])),
            shlex.split(command(["pkg-config", "--libs", "libcrypto"])),
        )
    include = os.environ.get("ABC_OPENSSL_INCLUDE")
    if not include or not (Path(include) / "openssl/evp.h").is_file():
        raise ValueError("Set ABC_OPENSSL_INCLUDE to the OpenSSL include directory")
    dll = Path(os.environ.get("ABC_OPENSSL_LIBRARY", "C:/Program Files/Git/mingw64/bin/libcrypto-3-x64.dll"))
    shutil.copyfile(dll, directory / "libcrypto-3-x64.dll")
    exports = directory / "libcrypto.def"
    exports.write_text("LIBRARY libcrypto-3-x64.dll\nEXPORTS\n" + "\n".join(OPENSSL_SYMBOLS) + "\n",
                       encoding="ascii")
    library = directory / "libcrypto.lib"
    command(["llvm-dlltool", "-m", "i386:x86-64", "-d", str(exports), "-l", str(library)])
    return ["-I", include], [str(library)]


def build_native(directory, options):
    cpp = options.language == "cpp"
    bridge = write_bridge(directory, cpp)
    cflags, libraries = openssl_flags(directory)
    flags = ["-O3", "-Wall", "-Wextra", "-I", str(ROOT / "src/crypto"), *cflags]
    if sys.platform != "win32":
        flags.append("-fPIC")
    if options.ubsan:
        flags.extend(["-fsanitize=undefined", "-fsanitize-trap=undefined"])
    source = PROVIDER / "c/interop.c"
    keccak = PROVIDER / "c/keccak_core.c"
    binary = directory / ("checks.dll" if sys.platform == "win32" else "checks.so")
    if cpp:
        objects = []
        for provider_source in (source, keccak):
            compiled = directory / provider_source.with_suffix(".o").name
            command(["clang", "-std=c11", *flags, "-c", str(provider_source), "-o", str(compiled)])
            objects.append(str(compiled))
        command(["clang++", "-std=c++20", "-shared", *flags, str(bridge),
                 str(PROVIDER / "cpp/interop.cpp"), *objects, *libraries, "-o", str(binary)])
    else:
        command(["clang", "-std=c11", "-shared", *flags, str(bridge), str(source), str(keccak),
                 *libraries, "-o", str(binary)])
    run = ctypes.CDLL(str(binary)).abc_interop_test
    run.argtypes = [ctypes.c_int, Input, Input, Input, ctypes.c_uint64, ctypes.c_size_t,
                    Output, ctypes.c_size_t]
    run.restype = ctypes.c_int
    return run


def native_call(run, profile, key, data, context, factor, size, capacity, repetitions=1):
    output = (ctypes.c_uint8 * capacity)(*([0xa5] * capacity))
    inputs = [Input(value, len(value)) for value in (key, data, context)]
    start = perf_counter_ns()
    status = run(profile, *inputs, factor, size, Output(ctypes.addressof(output), len(output)), repetitions)
    elapsed = perf_counter_ns() - start
    return status, bytes(output), elapsed


def read_vectors(path):
    for line, row in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        name, key, data, context, factor, size, expected = row.split("|")
        profile = int(name) if name.isdigit() else PROFILES.index(name) + 1
        yield (line, profile, bytes.fromhex(key), bytes.fromhex(data), bytes.fromhex(context),
               int(factor or 0), int(size or 0), None if expected == "!" else bytes.fromhex(expected))


def check_native(run, path):
    count = 0
    seen = set()
    for line, profile, key, data, context, factor, size, expected in read_vectors(path):
        capacity = len(expected) if expected is not None else WIDTHS[profile - 1] if profile <= 12 else size
        status, result, _ = native_call(run, profile, key, data, context, factor, size, capacity)
        if expected is None:
            assert status == 1 and result == b"\xa5" * capacity, f"line {line}: invalid input altered output"
        else:
            assert status == 0 and result == expected, f"line {line} {PROFILES[profile - 1]} failed ({status})"
        seen.add(profile)
        count += 1

    # Deliberate invalid dimensions, each with a sentinel caller buffer.
    for args in (
        (1, b"", b"", b"", 0, 0, 19),
        (13, bytes(15), b"", b"", 0, 6, 6),
        (14, bytes(20), b"", b"", 0, 5, 5),
        (17, b"password", b"salt", b"", 0, 16, 16),
        (17, b"password", b"salt", b"", 1 << 31, 16, 16),
        (19, bytes(20), b"", b"", 0, 255 * 64 + 1, 255 * 64 + 1),
    ):
        status, result, _ = native_call(run, *args)
        assert status == 1 and result == b"\xa5" * args[-1], f"invalid profile {args[0]} altered output"
    assert seen == set(range(1, len(PROFILES) + 1)), "expected a vector for each interop profile"
    print(f"passed {count} vectors across {len(seen)} interop profiles")


def benchmark_native(run):
    print("profile,workload_size,repetitions,elapsed_ns")
    for profile, name in enumerate(PROFILES, 1):
        sizes = (16, 256, 4096) if profile <= 12 else (6, 7, 8) if profile <= 16 else (16, 32, 64)
        key = b"" if profile <= 4 else bytes(range(32))
        for size in sizes:
            requested = 0 if profile <= 12 else size
            capacity = WIDTHS[profile - 1] if profile <= 12 else size
            data = bytes(i & 255 for i in range(size)) if profile <= 12 else b"" if profile <= 16 else b"ABC profile salt"
            context = b"ABC profile info" if profile >= 18 else b""
            factor = 1_700_000_000 if 13 <= profile <= 16 else 1000 if profile == 17 else 0
            repetitions = 1
            while True:
                status, _, elapsed = native_call(run, profile, key, data, context, factor, requested, capacity, repetitions)
                if status:
                    raise RuntimeError(f"{name} rejected benchmark input ({status})")
                if elapsed >= 25_000_000:
                    print(f"{name},{size},{repetitions},{elapsed}")
                    break
                repetitions *= 2


def swift_consumer(directory, options):
    dependencies = []
    imports = []
    cases = []
    for profile in range(1, len(PROFILES) + 1):
        _, _, _, enum = leaf(profile)
        dependencies.append(f'.product(name: "Abc{enum}", package: "crypto")')
        imports.append(f"import Abc{enum}")
        if profile <= 4:
            call = f"{enum}.digest(input: input)"
        elif profile <= 12:
            call = f"{enum}.authenticate(key: key, input: input)"
        elif profile <= 16:
            factor = "counter" if profile == 13 else "unixSeconds"
            call = f"{enum}.generate(key: key, {factor}: factor, digits: size)"
        elif profile == 17:
            cases.append(
                f"case {profile}:\n"
                "    guard let iterations = UInt32(exactly: factor) else { throw Failure.fixture }\n"
                f"    return try {enum}.derive(password: key, salt: input, iterations: iterations, length: size)"
            )
            continue
        else:
            call = f"{enum}.derive(ikm: key, salt: input, info: context, length: size)"
        cases.append(f"case {profile}: return try {call}")

    source = directory / "Sources/InteropConsumer"
    source.mkdir(parents=True)
    (directory / "Package.swift").write_text(
        '// swift-tools-version: 6.1\nimport PackageDescription\n'
        'let package = Package(name: "InteropConsumer", platforms: [.macOS(.v13)],\n'
        f'dependencies: [.package(path: {json.dumps((ROOT / "src/crypto").as_posix())})],\n'
        'targets: [.executableTarget(name: "InteropConsumer", dependencies: [\n'
        + ",\n".join(dependencies) + '])])\n', encoding="utf-8",
    )
    (source / "main.swift").write_text(
        "\n".join(imports) + "\nimport Foundation\nimport Dispatch\n"
        + "let names = " + json.dumps(PROFILES) + "\n"
        + 'func evaluate(_ id: Int, _ key: [UInt8], _ input: [UInt8], _ context: [UInt8],\n'
        + '              _ factor: UInt64, _ size: Int) throws -> [UInt8] {\n'
        + "switch id {\n" + "\n".join(cases) + "\ndefault: throw Failure.fixture\n}}\n"
        + SWIFT_MAIN, encoding="utf-8",
    )
    command_line = ["swift", "run", "--package-path", str(directory), "--scratch-path", str(directory / "build"),
                    "--configuration", "release", "InteropConsumer"]
    command_line.append("--benchmark" if options.benchmark else str(options.vectors.resolve()))
    print(command(command_line))


SWIFT_MAIN = r"""
enum Failure: Error { case fixture, vector(Int), invalidAccepted, benchmark }

func bytes(_ value: Substring) throws -> [UInt8] {
    guard value.utf8.count.isMultiple(of: 2) else { throw Failure.fixture }
    var result: [UInt8] = []
    var cursor = value.startIndex
    while cursor < value.endIndex {
        let end = value.index(cursor, offsetBy: 2)
        guard let byte = UInt8(value[cursor..<end], radix: 16) else { throw Failure.fixture }
        result.append(byte)
        cursor = end
    }
    return result
}

func reject(_ id: Int, _ key: [UInt8], _ salt: [UInt8], _ factor: UInt64, _ size: Int) throws {
    if (try? evaluate(id, key, salt, [], factor, size)) != nil { throw Failure.invalidAccepted }
}

let argument = CommandLine.arguments[1]
if argument == "--benchmark" {
    print("profile,workload_size,repetitions,elapsed_ns")
    for (offset, name) in names.enumerated() {
        let id = offset + 1
        let sizes = id <= 12 ? [16, 256, 4096] : id <= 16 ? [6, 7, 8] : [16, 32, 64]
        let key = id <= 4 ? [] : (0..<32).map { UInt8($0) }
        let context = id >= 18 ? Array("ABC profile info".utf8) : []
        let factor: UInt64 = id <= 12 ? 0 : id <= 16 ? 1_700_000_000 : id == 17 ? 1000 : 0
        for size in sizes {
            let input = id <= 12 ? (0..<size).map { UInt8(truncatingIfNeeded: $0) }
                : id <= 16 ? [] : Array("ABC profile salt".utf8)
            let requested = id <= 12 ? 0 : size
            var repetitions = 1
            while true {
                let start = DispatchTime.now().uptimeNanoseconds
                for _ in 0..<repetitions {
                    if try evaluate(id, key, input, context, factor, requested).isEmpty { throw Failure.benchmark }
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
    let fixture = try String(contentsOfFile: argument, encoding: .ascii)
    var seen: Set<Int> = []
    var count = 0
    for (offset, row) in fixture.split(whereSeparator: \.isNewline).enumerated() where !row.hasPrefix("#") {
        let fields = row.split(separator: "|", omittingEmptySubsequences: false)
        guard fields.count == 7,
              let id = Int(fields[0]) ?? names.firstIndex(of: String(fields[0])).map({ $0 + 1 }),
              names.indices.contains(id - 1),
              let factor = UInt64(fields[4].isEmpty ? "0" : fields[4]),
              let size = Int(fields[5].isEmpty ? "0" : fields[5]) else { throw Failure.fixture }
        let key = try bytes(fields[1]), input = try bytes(fields[2]), context = try bytes(fields[3])
        if fields[6] == "!" {
            if (try? evaluate(id, key, input, context, factor, size)) != nil { throw Failure.invalidAccepted }
        } else {
            let expected = try bytes(fields[6])
            guard try evaluate(id, key, input, context, factor, size) == expected else {
                throw Failure.vector(offset + 1)
            }
        }
        seen.insert(id)
        count += 1
    }
    try reject(13, [UInt8](repeating: 0, count: 15), [], 0, 6)
    try reject(14, [UInt8](repeating: 0, count: 20), [], 0, 5)
    try reject(17, Array("password".utf8), Array("salt".utf8), 0, 16)
    try reject(17, Array("password".utf8), Array("salt".utf8), 1 << 31, 16)
    try reject(19, [UInt8](repeating: 0, count: 20), [], 0, 255 * 64 + 1)
    guard seen.count == names.count else { throw Failure.fixture }
    print("passed \(count) vectors across \(seen.count) interop profiles")
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp", "swift"), required=True)
    parser.add_argument("--benchmark", "--bench", dest="benchmark", action="store_true")
    parser.add_argument("--vectors", type=Path, default=FIXTURE)
    parser.add_argument("--ubsan", action="store_true")
    options = parser.parse_args()
    with TemporaryDirectory(prefix=f"abc-interop-{options.language}-", ignore_cleanup_errors=sys.platform == "win32") as temp:
        directory = Path(temp)
        if options.language == "swift":
            swift_consumer(directory, options)
        else:
            run = build_native(directory, options)
            if options.benchmark:
                benchmark_native(run)
            else:
                check_native(run, options.vectors)


if __name__ == "__main__":
    main()
