# Key derivation functions

[Cryptography directory](../README.md)

A key derivation function (KDF) produces key bytes for a particular purpose. Select the profile based on the type of input, wire-format requirements, and resource budget.

| Profile | Typical application | Main trade-off |
| --- | --- | --- |
| [HKDF-SHA-256](hkdf-sha256/README.md) | Derive separate subkeys from suitable secret key material or an authenticated key exchange. | Inexpensive expansion and context separation. Its speed makes it unsuitable for password stretching. |
| [HKDF-SHA-384](hkdf-sha384/README.md) · [HKDF-SHA-512](hkdf-sha512/README.md) | Derive subkeys when the protocol specifies the corresponding HMAC PRF. | The hash determines extraction width and maximum expansion length. |
| [HKDF-SHA3-256](hkdf-sha3-256/README.md) · [HKDF-SHA3-512](hkdf-sha3-512/README.md) · [HKDF-SM3](hkdf-sm3/README.md) | Extract and expand when interoperating with these exact byte-level digest profiles. | The selected digest defines the maximum of 255 output blocks. |
| [PBKDF2-HMAC-SHA1](pbkdf2-hmac-sha1/README.md) | Compatibility for existing byte-password formats. | CPU work accumulates over the iteration count. The application controls admitted work and selects a current password KDF for new designs. |
| Counter HMAC KBKDF · [SHA-256](kbkdf-ctr-hmac-sha256/README.md) · [SHA-384](kbkdf-ctr-hmac-sha384/README.md) · [SHA-512](kbkdf-ctr-hmac-sha512/README.md) · [SHA3-256](kbkdf-ctr-hmac-sha3-256/README.md) | Subkeys from an established PRF key under SP 800-108. | Independent blocks. The protocol supplies the full fixed-information framing. |
| One-Step hash · [SHA-256](onestep-sha256/README.md) · [SHA-384](onestep-sha384/README.md) · [SHA-512](onestep-sha512/README.md) · [SHA3-256](onestep-sha3-256/README.md) | Derive from a shared secret and FixedInfo under SP 800-56C. | One hash per block counter. Match the protocol's FixedInfo. |
| One-Step HMAC · [SHA-256](onestep-hmac-sha256/README.md) · [SHA-384](onestep-hmac-sha384/README.md) · [SHA-512](onestep-hmac-sha512/README.md) · [SHA3-256](onestep-hmac-sha3-256/README.md) | Salted One-Step derivation after key establishment. | The salt serves as HMAC key; empty selects the hash-specific zero default. |
| X9.63 KDF · [SHA-256](x963kdf-sha256/README.md) · [SHA-384](x963kdf-sha384/README.md) · [SHA-512](x963kdf-sha512/README.md) · [SHA3-256](x963kdf-sha3-256/README.md) | Protocols that explicitly name X9.63 and the chosen digest. | SharedInfo and counter placement must agree on both ends. |
| TLS 1.3 HKDF-Expand-Label · [SHA-256](tls13-expand-label-sha256/README.md) · [SHA-384](tls13-expand-label-sha384/README.md) | TLS and related key schedules using the TLS label frame. | The frame binds the purpose and output length. Expansion chains up to 255 HMAC blocks. |
| KMAC KBKDF · [128](kbkdf-kmac128/README.md) · [256](kbkdf-kmac256/README.md) | KMAC-based derivation with protocol label and context. | Fixed-length KMAC framing binds the requested output length. |
| [Argon2id v1.3](argon2id/README.md) | Password verification or password-derived encryption keys when the format supports Argon2id. | Configurable memory, passes and lanes raise guessing cost and require a per-request resource budget. |
| [scrypt](scrypt/README.md) | Password derivation and interoperability with existing scrypt records or encrypted containers. | Memory-hard ROMix requires workspace and uses data-dependent memory accesses. |
| [PBKDF2-HMAC-SHA-256](pbkdf2-hmac-sha256/README.md) | Password-based formats that specify PBKDF2 with the SHA-256 PRF. | Widely deployed, with low memory requirements. Each iteration adds computation. |
| [PBKDF2-HMAC-SHA-384](pbkdf2-hmac-sha384/README.md) · [PBKDF2-HMAC-SHA-512](pbkdf2-hmac-sha512/README.md) | Password-based formats that specify PBKDF2 with the corresponding SHA-2 PRF. | Match the explicit PRF, salt, iteration count and output length in the format. |

Consult the language guide for byte ownership, error behavior, parameter
limits and provider dependencies. For persisted password records, retain the
algorithm identifier, version where applicable, salt and cost parameters.
Define a stable byte encoding at the application boundary and apply resource
limits before using stored or remote parameters.

The key derivation portfolio provides language-specific consumption,
proof and performance commands for the 20 counter, One-Step, X9.63,
TLS and KMAC profiles. [Profile and SDK index](../../internal/providers/key-derivation/README.md) · [Qualification](../../../docs/plan/key-derivation-qualification.md)

## Verify the implementations

To run the four portable Rust vector suites from the repository root, use the pinned toolchain and shared workspace.

```sh
cargo +1.92.0 test --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-argon2id -p abc-hkdf-sha256 -p abc-pbkdf2-hmac-sha256 -p abc-scrypt
```

For research, record the exact source revision, toolchain, target, input assumptions, and theorem or test entry point. For integration, also verify the provider version, caller and provider memory ownership, and protocol format. Reproduce comparable workloads using public fixtures. [Cross-language qualifications](../../../docs/plan/multi-language-qualification.md) · [Proof and performance evidence](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)
