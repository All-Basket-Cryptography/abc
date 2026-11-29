# Sponge profiles

[Cryptography index](../../../crypto/README.md) · [Language index](../../../../docs/guides/languages.md) · [Qualification](../../../../docs/plan/sponge-qualification.md)

This portfolio provides 20 byte-oriented algorithms in C, C++, C#, Go,
Java, JavaScript, Kotlin, Python, Rust, Swift and TypeScript. Each profile
page defines its API and links the algorithm-specific sources. The
implementations share framing and permutation code within their language.

## Profiles

| Profiles | Specification | Contract |
| --- | --- | --- |
| [cSHAKE128](../../../crypto/hash/cshake128/README.md) · [cSHAKE256](../../../crypto/hash/cshake256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Customizable SHAKE with function-name and customization fields. |
| [KMAC128](../../../crypto/mac/kmac128/README.md) · [KMAC256](../../../crypto/mac/kmac256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Keyed authentication with the requested tag length in the frame. |
| [KMACXOF128](../../../crypto/mac/kmacxof128/README.md) · [KMACXOF256](../../../crypto/mac/kmacxof256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Keyed extendable output with an encoded zero trailer. |
| [TupleHash128](../../../crypto/hash/tuplehash128/README.md) · [TupleHash256](../../../crypto/hash/tuplehash256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Ordered, length-encoded fields with a bound output length. |
| [TupleHashXOF128](../../../crypto/hash/tuplehashxof128/README.md) · [TupleHashXOF256](../../../crypto/hash/tuplehashxof256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Ordered, length-encoded fields with extendable output. |
| [ParallelHash128](../../../crypto/hash/parallelhash128/README.md) · [ParallelHash256](../../../crypto/hash/parallelhash256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Tree hash with a caller-selected leaf size and bound output length. |
| [ParallelHashXOF128](../../../crypto/hash/parallelhashxof128/README.md) · [ParallelHashXOF256](../../../crypto/hash/parallelhashxof256/README.md) | [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | Tree hash with a caller-selected leaf size and extendable output. |
| [TurboSHAKE128](../../../crypto/hash/turboshake128/README.md) · [TurboSHAKE256](../../../crypto/hash/turboshake256/README.md) | [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861.html) | 12-round Keccak XOF with a one-byte domain. |
| [KT128](../../../crypto/hash/kt128/README.md) · [KT256](../../../crypto/hash/kt256/README.md) | [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861.html) | 12-round tree XOF with 8,192-byte chunks and arbitrary customization bytes. |
| [Ascon-Hash256](../../../crypto/hash/ascon-hash256/README.md) | [SP 800-232](https://doi.org/10.6028/NIST.SP.800-232) | Fixed 32-byte Ascon digest. |
| [Ascon-XOF128](../../../crypto/hash/ascon-xof128/README.md) | [SP 800-232](https://doi.org/10.6028/NIST.SP.800-232) | Ascon XOF with positive output length. |

SP 800-185 profiles follow the December 2016 final. The API takes output
lengths in bytes and accepts zero for those profiles. RFC 9861 profiles
and Ascon-XOF128 require positive output lengths. Ascon follows the
little-endian representation in the August 2025 final.
[FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) · [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) · [RFC 9861](https://www.rfc-editor.org/rfc/rfc9861.html) · [SP 800-232](https://doi.org/10.6028/NIST.SP.800-232)

## Build and consume

Use the sources in the algorithm's `impl/<language>` directory. A hash or
XOF entry point exposes a digest operation and a KMAC entry point exposes
authentication. Follow the case and argument order of the API for your
language. Caller-owned output buffers determine the output length where
the signature takes a buffer.

| Language | Consume from a checkout |
| --- | --- |
| C | Include the algorithm header and link the shared native sponge and Keccak sources. [C build](c/README.md) |
| C++ | Include the profile header and link the shared C++ sponge and Keccak sources. [C++ build driver](cpp/check.py) |
| C# | Reference the .NET 10 project and import `Abc.Cryptography.Algorithms`. [Library project](csharp/Abc.Cryptography.Sponge.csproj) · [Consumer](csharp/tests/Consumer.csproj) |
| Go | Import the algorithm package from the `src/crypto` module. [Workspace setup](go/README.md) |
| Java | Compile the JAR with JDK 17 and import the profile class from `org.allbasket.abc.algorithms`. [JVM build driver](java/check.py) |
| JavaScript | Import the profile's `index.mjs` and pass `Uint8Array` values. [Node consumer](check-ecmascript.mjs) |
| Kotlin | Use Kotlin 2.1.21 on JDK 17 and import the object from `org.allbasket.abc.algorithms.kotlin`. [JVM build driver](java/check.py) |
| Python | Import the profile module with the repository root on the module search path. Use `importlib.import_module` for paths with hyphens. [Python consumer](python/check.py) |
| Rust | Select the algorithm's `impl/rust` directory as a Cargo path dependency. [Cargo usage](rust/README.md) |
| Swift | Add the crypto package as a local dependency and select the profile-specific library product. [SwiftPM products](../../../crypto/Package.swift) · [Separate consumer](../../../../tools/compatibility/portfolio/swift/Package.swift) |
| TypeScript | Import the profile's `index.mts` with an ESM-capable TypeScript toolchain. [Node consumer](check-ecmascript.mjs) |

For example, add the `AbcCShake128` product from the local Swift package
at `src/crypto`, then call `AbcCShake128.digest(message:name:custom:length:)`.
For Go, a checkout-consumer workspace exposes the matching package at
`github.com/All-Basket-Cryptography/abc/src/crypto/hash/cshake128/impl/go`.

## Verify and measure

Run from the repository root with the selected language toolchains available.
The output paths are fresh directories. Use `--languages` to choose installed
lanes. The Swift lane uses macOS, and the C and C++ conformance runners use
Clang with undefined-behavior sanitization. On Windows, load
`tools/build/abc-env.ps1` before running the tools.
[Build setup](../../../../tools/build/README.md) · [Windows storage](../../../../tools/build/README.md#windows-local-storage)

```sh
python -B -m tools.compatibility.portfolio.sponge --output .abc/sponge-replay
python -B src/internal/providers/sponge/spec/check.py
python -B -m tools.benchmarks.sponge --output .abc/sponge-benchmark
```

The shared fixture has 137 known results and 13 expected rejections. The
Lean model and the language consumers replay those same rows. The benchmark
measures warmed one-shot calls on public 64-, 4,096- and 65,536-byte workloads
with 32-byte outputs.
[Vectors](vectors.txt) · [Proof guide](spec/README.md) · [Conformance scope](../../../../docs/plan/sponge-qualification.md#verification) · [Benchmark details](../../../../docs/plan/sponge-qualification.md#benchmarks)
