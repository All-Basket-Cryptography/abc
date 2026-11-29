# scrypt

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md)

## Construction and application

scrypt first uses PBKDF2-HMAC-SHA-256 to fill `p` lanes of `128*r` bytes. ROMix fills a table with successive BlockMix states, then performs a second pass selecting a saved row using the current state's Integerify value. BlockMix uses the Salsa20/8 core. After the lanes are processed, a second PBKDF2 call derives the requested output from the lane bytes. Each PBKDF2 call uses one iteration. The main cost comes from ROMix. [RFC 7914 §§ 2–6](https://www.rfc-editor.org/rfc/rfc7914.html#section-2) · [ABC PBKDF2](../pbkdf2-hmac-sha256/README.md)

Use scrypt for password derivation when a format specifies it or requires a compatible memory-hard KDF. Preserve the exact `N`, `r`, `p`, salt and required output length, and generate a fresh random salt for each new record. ROMix raises the memory cost of guessing and uses data-dependent lookups. Limit memory, work and concurrency before deriving from externally supplied parameters. ABC returns raw derived bytes. Formats such as the scrypt parameters in PKCS #8 specify a separate encoding. [RFC 7914 ASN.1 format](https://www.rfc-editor.org/rfc/rfc7914.html#section-7) · [RFC 7914 security considerations](https://www.rfc-editor.org/rfc/rfc7914.html#section-14) · [Percival's sequential memory-hardness paper](https://www.tarsnap.com/scrypt/scrypt.pdf)

## Implementations and assurance

The CPU and memory cost `N` is a power of two greater than one, the lane size parameter `r` and lane count `p` are positive, and the RFC and target impose further bounds. Portable Rust `Parameters::new(N, r, p)` validates this shape. Its `workspace_size()` reserves `128*r*(p+N+1)` bytes for input lanes, one reusable ROMix table and one BlockMix buffer, subject to checked sizes. `derive` fills caller-owned output and workspace without implicit allocation. Read each leaf for allocation limits and buffer ownership. [Rust source and API](impl/rust/src/lib.rs) · [All 11 languages](impl/README.md)

The x86-64 portable Rust proof checks the extracted parameter constructor and its ordered guards, Salsa20/8, BlockMix, both ROMix passes, and both calls to the actual checked PBKDF2 provider. The concrete derivation returns RFC bytes for admitted password, salt, workspace and output lengths. The repository tests RFC vectors and compares 144 cases with Python's OpenSSL scrypt. Provider-error effects, secret-workspace erasure and hardware leakage require separate evidence. [Proof scope and reproduction](spec/README.md#concrete-pbkdf2-composition) · [RFC vectors](https://www.rfc-editor.org/rfc/rfc7914.html#section-12) · [Differential harness](spec/verify.py)

## Benchmark and follow-up

The alternating-buffer implementation reduces full-lane copies while retaining the same ROMix table and data-dependent access pattern. Across three paired workloads on Windows x64 with an Intel Core i7-12700K, the recorded median changes ranged from −2.4% to +1.0% for C, C++, JavaScript and TypeScript. Direct OpenSSL was faster than both portable ECMAScript implementations for these workloads. Use the archived samples, version pins and baseline to reproduce the comparison. Further work includes source refinement for other leaves and target-specific study of memory traffic, leakage and workspace lifetime. [Raw samples](../../../../docs/status/scrypt-alternating-benchmark.json) · [Reproduction](../../../../tools/benchmarks/README.md#paired-scrypt-romix-measurements) · [Portfolio evidence](../../../../docs/plan/portfolio-verification.md)
