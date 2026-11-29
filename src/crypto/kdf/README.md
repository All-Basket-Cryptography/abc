# Key derivation functions

[Cryptography directory](../README.md)

A key derivation function (KDF) produces key bytes for a particular purpose. Select the profile based on the type of input, wire-format requirements, and resource budget.

| Profile | Typical application | Main trade-off |
| --- | --- | --- |
| [HKDF-SHA-256](hkdf-sha256/README.md) | Derive separate subkeys from suitable secret key material or an authenticated key exchange. | Inexpensive expansion and context separation. Its speed makes it unsuitable for password stretching. |
| [HKDF-SHA-384](hkdf-sha384/README.md) · [HKDF-SHA-512](hkdf-sha512/README.md) | Derive subkeys when the protocol specifies the corresponding HMAC PRF. | The hash determines extraction width and maximum expansion length. |
| [Argon2id v1.3](argon2id/README.md) | Password verification or password-derived encryption keys when the format supports Argon2id. | Configurable memory, passes and lanes raise guessing cost and require a per-request resource budget. |
| [scrypt](scrypt/README.md) | Password derivation and interoperability with existing scrypt records or encrypted containers. | Memory-hard ROMix requires workspace and uses data-dependent memory accesses. |
| [PBKDF2-HMAC-SHA-256](pbkdf2-hmac-sha256/README.md) | Password-based formats that specify PBKDF2 with the SHA-256 PRF. | Widely deployed, with low memory requirements. Each iteration adds computation. |
| [PBKDF2-HMAC-SHA-384](pbkdf2-hmac-sha384/README.md) · [PBKDF2-HMAC-SHA-512](pbkdf2-hmac-sha512/README.md) | Password-based formats that specify PBKDF2 with the corresponding SHA-2 PRF. | Match the explicit PRF, salt, iteration count and output length in the format. |

Consult the language guide for byte ownership, error behavior, parameter
limits and provider dependencies. For persisted password records, retain the
algorithm identifier, version where applicable, salt and cost parameters.
Define a stable byte encoding at the application boundary and apply resource
limits before using stored or remote parameters.

## Verify the implementations

To run the four portable Rust vector suites from the repository root, use the pinned toolchain and shared workspace.

```sh
cargo +1.92.0 test --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-argon2id -p abc-hkdf-sha256 -p abc-pbkdf2-hmac-sha256 -p abc-scrypt
```

For research, record the exact source revision, toolchain, target, input assumptions, and theorem or test entry point. For integration, also verify the provider version, caller and provider memory ownership, and protocol format. Reproduce comparable workloads using public fixtures. [Cross-language qualifications](../../../docs/plan/multi-language-qualification.md) · [Proof and performance evidence](../../../docs/plan/portfolio-verification.md) · [Benchmark reproduction](../../../tools/benchmarks/README.md)
