# Key derivation qualification

[Qualification index](README.md) · [Profile catalog and SDKs](../../src/internal/providers/key-derivation/README.md#profiles) · [Benchmark tools](../../tools/benchmarks/README.md)

This portfolio covers 20 byte-oriented key derivation profiles across
11 programming languages. The four counter or hash families each use
SHA-256, SHA-384, SHA-512 or SHA3-256 as specified. The remaining profiles
use TLS 1.3 HKDF-Expand-Label with SHA-256 or SHA-384 and KBKDF with
KMAC128 or KMAC256.

## Construction contracts

| Construction | Framing and parameters | Primary reference |
| --- | --- | --- |
| Counter HMAC KBKDF | HMAC over a 32-bit big-endian counter followed by opaque fixed information. The caller binds Label, Context and requested length using the protocol's injective encoding. | [NIST SP 800-108r1-upd1 §4.1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) |
| One-Step KDF | Hash or HMAC over the 32-bit big-endian counter, secret and FixedInfo in that order. Empty HMAC salt selects 64, 128, 128 or 136 zero bytes for the four respective hashes. | [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2) |
| X9.63 KDF | Hash over the secret, the 32-bit big-endian counter, and protocol-encoded SharedInfo in that order. | [RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1) |
| TLS 1.3 HKDF-Expand-Label | A big-endian 16-bit requested byte length precedes the byte-counted prefixed label and context. HKDF-Expand chains prior blocks with a counter byte. | [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) · [RFC 5869 §2.3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3) |
| KMAC KBKDF | Fixed-length KMAC uses context as message and label as customization. Minimum key size is 16 or 32 bytes. | [NIST SP 800-108r1-upd1 §4.4](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) · [NIST SP 800-185 §4](https://csrc.nist.gov/pubs/sp/800/185/final) |

Counters start at one. The final block is truncated to the requested byte
length. The common byte ABI admits lengths from one through
`0x1fffffff` and requires nonempty secret material. TLS additionally
requires 32 or 48 bytes of secret, a label of 1–249 bytes before the
prefix, context up to 255 bytes, and at most 255 blocks. Applications
bind exact field encodings, prevent cross-purpose key reuse, and choose
resource limits suited to their deployment. Key establishment and
password processing have separate protocol or password-KDF steps.
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) · [KDF catalog](../../src/crypto/kdf/README.md)

## Verification

The public fixture contains 190 rows, including 138 known results and 52
expected rejections. Its sources include the ACVP suites `KDF-1.0`,
`KDA-OneStep-Sp800-56Cr2`, `KDF-KMAC-Sp800-108r1`, and
`kdf-components-ansix9.63-1.0` at revision
`975de31eb83d87039ec88934fdc47d8c312b892d`, and RFC 9001 Appendix A.1
TLS expansion examples. ACVP group and case IDs accompany the fixture rows.
The generator checks supplemental cases with independent OpenSSL 3.5.4
`KBKDF`, `SSKDF`, `X963KDF`, `TLS13-KDF` and KMAC paths. Supplemental
fixtures cover default and supplied salt, truncation, TLS maximum
expansion, and rejected parameter bounds.
[Public fixture](../../src/internal/providers/key-derivation/vectors.txt) · [ACVP revision](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files) · [RFC 9001 Appendix A.1](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-A.1) · [Vector generator](../../tools/compatibility/portfolio/key_derivation_vectors.py)

The replay invokes the public language entry points. From the checkout
root, select installed language lanes with `--languages` and a fresh
output directory. Use a macOS runner for Swift.
[Runtime replay driver](../../tools/compatibility/portfolio/key_derivation.py) · [Language prerequisites](../../src/internal/providers/key-derivation/README.md#build-and-consume)

```sh
python -B -m tools.compatibility.portfolio.key_derivation --inventory
python -B -m tools.compatibility.portfolio.key_derivation --output .abc/key-derivation-replay
```

### Lean model

Lean checks byte-frame definitions, 32-bit and TLS counter bounds, output
length and prefix properties for block expansion, salt selection, TLS
frame parsing and its binding to length, HKDF chaining, and the KMAC
minimum key and length-dependent framing. The reference instantiates the
primitive interfaces with the repository's modeled SHA-2, Keccak, HMAC
and KMAC and replays all the public rows. The proofs apply to the Lean
model and stated primitive assumptions. Language KATs give sampled
agreement with published outputs. Source-to-model correspondence,
computational security reductions, and target-specific analysis of
compiler, provider, and leakage behavior remain separate research work.
[Composition model](../../src/internal/providers/key-derivation/spec/KeyDerivation.lean) · [Concrete reference](../../src/internal/providers/key-derivation/spec/KeyDerivationReference.lean) · [Lean fixture runner](../../src/internal/providers/key-derivation/spec/KeyDerivationVectors.lean)

```sh
python -B src/internal/providers/key-derivation/spec/check.py
```

## Benchmarks

The runner measures warmed one-shot calls deriving 32, 64 and 1,024
**output bytes**. Public secret bytes run from 0 through 31, or 0 through
47 for TLS-SHA384. The input uses ASCII `ABC benchmark context` for the
information or context field, 32 copies of `0xa5` for supplied salt, and
ASCII `ABC benchmark` for the label. Inputs are prepared outside the
timed loops. Timing includes the profile's derivation, framing, and
output handling. The runner excludes toolchain setup and build time.
[Benchmark driver](../../tools/benchmarks/key_derivation.py) · [Measurement methods](../../tools/benchmarks/README.md#regression-reproduction)

```sh
python -B -m tools.benchmarks.key_derivation --output .abc/key-derivation-benchmark
```

Use `--languages` to select installed lanes. Each lane records 60
measurements, per-language logs, repetition counts, and elapsed time per
operation. Environment metadata accompanies the consolidated CSV. Use
the recorded runtime, compiler, architecture and workload for comparisons.
Repeat on the target host when deciding between implementations, and
evaluate secret-dependent behavior with separate leakage tests.
[Timing and leakage evidence](../../tools/benchmarks/README.md#timing-and-leakage-evidence)

### Hosted reference measurements

The candidate at `142d630` completed 660 measurements. The excerpt
reports microseconds per operation for deriving 64 bytes. The CSV also
includes 32- and 1,024-byte results for every profile and language.
[Full CSV](key-derivation-benchmarks.csv) · [Hosted run and raw logs](https://github.com/All-Basket-Cryptography/abc/actions/runs/46280234273)

| Language | Counter HMAC-SHA-256 | TLS Expand-Label SHA-256 | KMAC128 KDF |
| --- | ---: | ---: | ---: |
| C | 0.955 | 1.042 | 0.861 |
| C++ | 1.805 | 1.910 | 0.863 |
| C# | 2.775 | 2.735 | 7.129 |
| Go | 0.598 | 0.719 | 2.419 |
| Java | 6.485 | 1.616 | 11.721 |
| JavaScript | 4.741 | 4.458 | 23.908 |
| Kotlin | 7.805 | 1.970 | 21.636 |
| Python | 4.505 | 5.117 | 729.256 |
| Rust | 0.261 | 0.312 | 0.866 |
| Swift | 2.646 | 2.755 | 7.626 |
| TypeScript | 8.259 | 4.594 | 22.826 |

| Runner group | CPU and toolchain |
| --- | --- |
| C, C++, Go, Rust | AMD EPYC 9V45, Linux x64. Clang 18.1.3, Go 1.27.4 and Rust 1.92.0 |
| Java and Kotlin | AMD EPYC 9V45, Linux x64. JDK 17.0.21.1 and Kotlin 2.1.21 |
| C# | Intel Xeon 6975P-C, Linux x64. .NET SDK 10.0.404 |
| JavaScript, TypeScript and Python | Intel Xeon 6975P-C, Linux x64. Node 24.12.0 and CPython 3.13.14 |
| Swift | Apple M1 virtual runner, macOS ARM64. Swift 6.1.2 |

API timing includes allocations and output copying where the interface
creates a result buffer. The callers of the C, Go and Rust interfaces
supply buffers. The measurements characterize these workloads on
the reported runners.

## Next research steps

Extend source-to-model proofs beyond the construction model, run
target-specific timing and erasure analyses, and quantify independent
counter-block scheduling on hardware that can exploit parallelism.
