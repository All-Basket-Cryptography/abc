"""Exercise the public C, C++ and Swift AES mode SDKs or measure their one-shot APIs."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .extended import ROOT


PROVIDER = ROOT / "src/internal/providers/aes-modes"
FIXTURE = PROVIDER / "vectors.txt"
SIZES = (16, 256, 4096)
PROFILES = tuple(
    (f"aes{bits}-{mode}", category, bits // 8 * (2 if mode in {"siv", "xts"} else 1))
    for mode, category in (
        ("cbc", "cipher"), ("ctr", "cipher"), ("cmac", "mac"), ("siv", "aead"),
        ("kw", "cipher"), ("kwp", "cipher"), ("xts", "cipher"),
    )
    for bits in ((128, 256) if mode == "xts" else (128, 192, 256))
)
OPENSSL_SYMBOLS = """
CRYPTO_clear_free CRYPTO_malloc CRYPTO_memcmp OPENSSL_cleanse OpenSSL_version
EVP_CIPHER_CTX_free EVP_CIPHER_CTX_new EVP_CIPHER_CTX_set_flags EVP_CIPHER_CTX_set_padding
EVP_CipherInit_ex EVP_CipherUpdate EVP_CipherFinal_ex
EVP_MAC_fetch EVP_MAC_free EVP_MAC_CTX_new EVP_MAC_CTX_free
EVP_MAC_init EVP_MAC_update EVP_MAC_final
OSSL_PARAM_construct_utf8_string OSSL_PARAM_construct_end
""".split() + [
    f"EVP_aes_{bits}_{mode}" for mode in ("cbc", "ctr", "wrap", "wrap_pad", "xts")
    for bits in ((128, 256) if mode == "xts" else (128, 192, 256))
]


def command(args, **options):
    result = subprocess.run(args, text=True, encoding="utf-8", capture_output=True,
                            timeout=240, check=False, **options)
    if result.returncode:
        raise RuntimeError(f"{args[0]} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout.strip()


def names(profile):
    algorithm, mode = profile.split("-")
    return profile.replace("-", "_"), algorithm.capitalize() + mode.capitalize()


def write_native_bridge(directory, cpp):
    includes = []
    cases = []
    for index, (profile, category, _) in enumerate(PROFILES, 1):
        snake, _ = names(profile)
        header = f"cpp/{snake}.hpp" if cpp else f"c/{snake}.h"
        includes.append(f'#include "{category}/{profile}/impl/{header}"')
        cmac = profile.endswith("-cmac")
        if cpp:
            namespace = f"abc::{snake}::"
            cipher = (f"{namespace}authenticate(view(key), view(input))" if cmac else
                      f"{namespace}seal(view(key), view(context), view(input))")
            opened = ("return ABC_AES_MODES_INVALID;" if cmac else
                      f"auto plain = {namespace}open(view(key), view(context), view(input));\n"
                      "            if (!plain) return ABC_AES_MODES_AUTH_FAILED;\n"
                      "            return copy(*plain, output, written);")
            call = f"if (!opening) return copy({cipher}, output, written);\n            {opened}"
        else:
            prefix = f"abc_{snake}"
            call = (
                f"if (opening || context.len != 0) return ABC_AES_MODES_INVALID;\n"
                f"            return {prefix}_authenticate(key, input, output, written);"
                if cmac else
                f"return (opening ? {prefix}_open : {prefix}_seal)(key, context, input, output, written);"
            )
        cases.append(f"        case {index}: {{\n            {call}\n        }}")

    path = directory / ("bridge.cpp" if cpp else "bridge.c")
    ffi = CPP_HELPERS if cpp else C_HELPERS
    path.write_text(
        "\n".join(includes) + "\n#include <string.h>\n" + ffi +
        """

static int invoke(int profile, int opening, abc_aes_modes_input key, abc_aes_modes_input context,
                  abc_aes_modes_input input, abc_aes_modes_output output, size_t *written) {
    switch (profile) {
""" + "\n".join(cases) + """
        default: return ABC_AES_MODES_INVALID;
    }
}

ABI int abc_aes_modes_test(int profile, int opening, abc_aes_modes_input key,
                abc_aes_modes_input context, abc_aes_modes_input input, abc_aes_modes_output output,
                size_t *written, size_t repetitions) {
""" + (CPP_LOOP if cpp else C_LOOP) + "}\n",
        encoding="utf-8",
    )
    return path


C_HELPERS = """
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
"""
CPP_HELPERS = """
#include <stdexcept>

static abc::aes_modes::View view(abc_aes_modes_input input) {
    return {input.data, input.len};
}

static int copy(const abc::aes_modes::Bytes &value, abc_aes_modes_output output, size_t *written) {
    if (value.size() > output.len) return ABC_AES_MODES_INVALID;
    if (!value.empty()) memcpy(output.data, value.data(), value.size());
    *written = value.size();
    return ABC_AES_MODES_OK;
}

#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
"""
C_LOOP = """
    for (size_t i = 0; i < repetitions; ++i) {
        const int status = invoke(profile, opening, key, context, input, output, written);
        if (status != ABC_AES_MODES_OK) return status;
    }
    return ABC_AES_MODES_OK;
"""
CPP_LOOP = """
    try {
""" + "".join("    " + line + "\n" for line in C_LOOP.splitlines() if line) + """
    } catch (const std::invalid_argument &) {
        return ABC_AES_MODES_INVALID;
    } catch (const std::exception &) {
        return ABC_AES_MODES_PROVIDER_ERROR;
    }
"""


# Add C linkage to the exported C++ fixture only.
C_HELPERS += "#define ABI EXPORT\n"
CPP_HELPERS += '#define ABI extern "C" EXPORT\n'


def openssl_library():
    return Path(os.environ.get("ABC_OPENSSL_LIBRARY", "C:/Program Files/Git/mingw64/bin/libcrypto-3-x64.dll"))


def openssl_flags(directory, symbols=OPENSSL_SYMBOLS, *, copy_dll=True):
    if sys.platform != "win32":
        return (shlex.split(command(["pkg-config", "--cflags", "libcrypto"])),
                shlex.split(command(["pkg-config", "--libs", "libcrypto"])))
    include = os.environ.get("ABC_OPENSSL_INCLUDE")
    if not include or not (Path(include) / "openssl/evp.h").is_file():
        raise ValueError("Set ABC_OPENSSL_INCLUDE to the OpenSSL include directory")
    dll = openssl_library()
    dll_name = "libcrypto-3-x64.dll" if copy_dll else dll.name
    if copy_dll:
        shutil.copyfile(dll, directory / dll_name)
    exports = directory / "libcrypto.def"
    exports.write_text(f"LIBRARY {dll_name}\nEXPORTS\n" + "\n".join(symbols) + "\n",
                       encoding="ascii")
    library = directory / "libcrypto.lib"
    command(["llvm-dlltool", "-m", "i386:x86-64", "-d", str(exports), "-l", str(library)])
    return ["-I", include], [str(library)]


class Input(ctypes.Structure):
    _fields_ = [("data", ctypes.c_char_p), ("len", ctypes.c_size_t)]


class Output(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("len", ctypes.c_size_t)]


def build_native(directory, options):
    cpp = options.language == "cpp"
    bridge = write_native_bridge(directory, cpp)
    cflags, libraries = openssl_flags(directory)
    flags = ["-O3", "-Wall", "-Wextra", "-I", str(ROOT / "src/crypto"), *cflags]
    if sys.platform != "win32":
        flags.append("-fPIC")
    if options.ubsan:
        flags.extend(["-fsanitize=undefined", "-fsanitize-trap=undefined"])
    source = PROVIDER / "c/aes_modes.c"
    binary = directory / ("checks.dll" if sys.platform == "win32" else "checks.so")
    if cpp:
        core = directory / "provider.o"
        command(["clang", "-std=c11", *flags, "-c", str(source), "-o", str(core)])
        command(["clang++", "-std=c++20", "-shared", *flags, str(bridge),
                 str(PROVIDER / "cpp/aes_modes.cpp"), str(core), *libraries, "-o", str(binary)])
    else:
        command(["clang", "-std=c11", "-shared", *flags, str(bridge), str(source),
                 *libraries, "-o", str(binary)])
    library = ctypes.CDLL(str(binary))
    run = library.abc_aes_modes_test
    run.argtypes = [ctypes.c_int, ctypes.c_int, Input, Input, Input, Output,
                    ctypes.POINTER(ctypes.c_size_t), ctypes.c_size_t]
    run.restype = ctypes.c_int
    return run


def native_call(run, index, opening, key, context, data, capacity, repetitions=1):
    output = (ctypes.c_uint8 * capacity)(*([0xa5] * capacity))
    written = ctypes.c_size_t(321)
    inputs = [Input(value, len(value)) for value in (key, context, data)]
    start = perf_counter_ns()
    status = run(index, opening, *inputs, Output(ctypes.addressof(output), len(output)),
                 ctypes.byref(written), repetitions)
    elapsed = perf_counter_ns() - start
    return status, written.value, bytes(output), elapsed


def read_vectors(path):
    profiles = {name: index for index, (name, _, _) in enumerate(PROFILES, 1)}
    for line_number, row in enumerate(path.read_text(encoding="ascii").splitlines(), 1):
        if not row or row.startswith("#"):
            continue
        profile, key, context, data, expected = row.split("|")
        index = int(profile) if profile.isdigit() else profiles[profile]
        yield line_number, index, *(bytes.fromhex(field) for field in (key, context, data, expected))


def check_native(run, path):
    seen = set()
    count = 0

    def verify(index, opening, key, context, data, want, failure=0):
        size = len(data) + 32 if want is None else max(len(want), len(data)) + 32
        status, written, result, _ = native_call(run, index, opening, key, context, data, size)
        if want is None:
            assert status == failure and written == 321 and result == b"\xa5" * size
        else:
            assert status == 0 and written == len(want)
            assert result == want + b"\xa5" * (size - len(want))

    for line, index, key, context, data, expected in read_vectors(path):
        name, _, _ = PROFILES[index - 1]
        mode = name.split("-")[1]
        try:
            verify(index, False, key, context, data, expected)
            if mode != "cmac":
                verify(index, True, key, context, expected, data)
            if mode in {"siv", "kw", "kwp"}:
                bad = bytes([expected[0] ^ 1]) + expected[1:]
                verify(index, True, key, context, bad, None, 2)
                verify(index, True, key, context, expected[:1], None, 2)
            if mode == "siv":
                verify(index, True, key, context + b"\x00", expected, None, 2)
        except AssertionError as error:
            raise AssertionError(f"line {line} {name} failed its vector or rejection checks") from error
        seen.add(index)
        count += 1

    assert seen == set(range(1, 21)), "expected a vector for each AES mode"
    for index in range(4, 7):
        key = bytes(PROFILES[index - 1][2])
        verify(index, False, key, b"\xff" * 16, bytes(17), None, 1)
    for index in (19, 20):
        key = bytes(PROFILES[index - 1][2])
        verify(index, False, key, bytes(16), bytes(16), None, 1)
    print(f"passed {count} vectors across {len(seen)} AES profiles")


def benchmark_native(run):
    print("profile,payload_bytes,repetitions,elapsed_ns")
    for index, (profile, _, key_size) in enumerate(PROFILES, 1):
        key = bytes(range(key_size))
        mode = profile.split("-")[1]
        context = bytes(16) if mode in {"cbc", "ctr", "xts"} else b"ABC benchmark context" if mode == "siv" else b""
        for size in SIZES:
            data = bytes(position & 255 for position in range(size))
            repetitions = 1
            while True:
                status, _, _, elapsed = native_call(run, index, False, key, context, data, size + 32, repetitions)
                if status:
                    raise RuntimeError(f"{profile} rejected benchmark input ({status})")
                if elapsed >= 25_000_000:
                    print(f"{profile},{size},{repetitions},{elapsed}")
                    break
                repetitions *= 2


def swift_consumer(directory, options):
    dependencies = []
    imports = []
    seal_cases = []
    open_cases = []
    for index, (profile, _, _) in enumerate(PROFILES, 1):
        _, enum = names(profile)
        dependencies.append(f'.product(name: "Abc{enum}", package: "crypto")')
        imports.append(f"import Abc{enum}")
        if profile.endswith("-cmac"):
            seal_cases.append(f"case {index}: return try {enum}.authenticate(key: key, input: input)")
        else:
            seal_cases.append(f"case {index}: return try {enum}.seal(key: key, context: context, input: input)")
            open_cases.append(f"case {index}: return try {enum}.open(key: key, context: context, input: input)")
    source_dir = directory / "Sources/AesModeConsumer"
    source_dir.mkdir(parents=True)
    (directory / "Package.swift").write_text(
        '// swift-tools-version: 6.1\nimport PackageDescription\n'
        'let package = Package(name: "AesModeConsumer", platforms: [.macOS(.v13)],\n'
        f'dependencies: [.package(path: {json.dumps((ROOT / "src/crypto").as_posix())})],\n'
        'targets: [.executableTarget(name: "AesModeConsumer", dependencies: [\n'
        + ",\n".join(dependencies) + '])])\n', encoding="utf-8",
    )
    (source_dir / "main.swift").write_text(
        "\n".join(imports) + "\nimport Foundation\nimport Dispatch\n"
        + "let names = " + json.dumps([profile for profile, _, _ in PROFILES]) + "\n"
        + "let keySizes = " + json.dumps([size for _, _, size in PROFILES]) + "\n"
        + "let sizes = " + json.dumps(SIZES) + "\n"
        + 'func seal(_ id: Int, _ key: [UInt8], _ context: [UInt8], _ input: [UInt8]) throws -> [UInt8] {\n'
        + "switch id {\n" + "\n".join(seal_cases) + "\ndefault: throw Failure.profile\n}}\n"
        + 'func open(_ id: Int, _ key: [UInt8], _ context: [UInt8], _ input: [UInt8]) throws -> [UInt8]? {\n'
        + "switch id {\n" + "\n".join(open_cases) + "\ndefault: throw Failure.profile\n}}\n"
        + SWIFT_MAIN, encoding="utf-8",
    )
    args = ["swift", "run", "--package-path", str(directory), "--scratch-path", str(directory / "build"),
            "--configuration", "release", "AesModeConsumer"]
    args.append("--benchmark" if options.benchmark else str(options.vectors.resolve()))
    print(command(args))


SWIFT_MAIN = r"""
enum Failure: Error { case profile, hex, fixture, vector(Int), integrity(Int), benchmark }

func bytes(_ value: Substring) throws -> [UInt8] {
    guard value.utf8.count.isMultiple(of: 2) else { throw Failure.hex }
    var result: [UInt8] = []
    var cursor = value.startIndex
    while cursor < value.endIndex {
        let end = value.index(cursor, offsetBy: 2)
        guard let byte = UInt8(value[cursor..<end], radix: 16) else { throw Failure.hex }
        result.append(byte)
        cursor = end
    }
    return result
}

let argument = CommandLine.arguments[1]
if argument == "--benchmark" {
    print("profile,payload_bytes,repetitions,elapsed_ns")
    for (offset, name) in names.enumerated() {
        let key = (0..<keySizes[offset]).map { UInt8($0) }
        let mode = String(name.split(separator: "-")[1])
        let context: [UInt8]
        if ["cbc", "ctr", "xts"].contains(mode) {
            context = [UInt8](repeating: 0, count: 16)
        } else {
            context = mode == "siv" ? Array("ABC benchmark context".utf8) : []
        }
        for size in sizes {
            let input = (0..<size).map { UInt8(truncatingIfNeeded: $0) }
            var repetitions = 1
            while true {
                let start = DispatchTime.now().uptimeNanoseconds
                for _ in 0..<repetitions {
                    if try seal(offset + 1, key, context, input).isEmpty { throw Failure.benchmark }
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
        guard fields.count == 5,
              let id = Int(fields[0]) ?? names.firstIndex(of: String(fields[0])).map({ $0 + 1 }),
              names.indices.contains(id - 1) else { throw Failure.fixture }
        let mode = String(names[id - 1].split(separator: "-")[1])
        let key = try bytes(fields[1]), context = try bytes(fields[2])
        let input = try bytes(fields[3]), expected = try bytes(fields[4])
        guard try seal(id, key, context, input) == expected else { throw Failure.vector(offset + 1) }
        if mode != "cmac" {
            guard try open(id, key, context, expected) == input else { throw Failure.vector(offset + 1) }
        }
        if ["siv", "kw", "kwp"].contains(mode) {
            var bad = expected
            bad[0] ^= 1
            guard try open(id, key, context, bad) == nil,
                  try open(id, key, context, Array(expected.prefix(1))) == nil else {
                throw Failure.integrity(offset + 1)
            }
        }
        if mode == "siv" {
            guard try open(id, key, context + [0], expected) == nil else { throw Failure.integrity(offset + 1) }
        }
        seen.insert(id)
        count += 1
    }
    guard seen.count == names.count else { throw Failure.fixture }
    print("passed \(count) vectors across \(seen.count) AES profiles")
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=("c", "cpp", "swift"), required=True)
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--vectors", type=Path, default=FIXTURE)
    parser.add_argument("--ubsan", action="store_true")
    options = parser.parse_args()
    with TemporaryDirectory(prefix=f"abc-aes-modes-{options.language}-", ignore_cleanup_errors=sys.platform == "win32") as temporary:
        directory = Path(temporary)
        if options.language == "swift":
            swift_consumer(directory, options)
        elif options.benchmark:
            benchmark_native(build_native(directory, options))
        else:
            check_native(build_native(directory, options), options.vectors)


if __name__ == "__main__":
    main()
