# PBKDF2-HMAC-SHA-256

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md)

## Construction and application

PBKDF2 repeatedly applies a pseudorandom function (PRF) to raise the cost of password guesses. This profile keys HMAC-SHA-256 with the password bytes. For output block `i`, the first PRF receives the salt and a one-based 32-bit big-endian index. Each subsequent PRF receives the previous 32-byte result. XOR the results in each chain, concatenate the blocks, and truncate to the requested length. Iterations and output length must be positive, with the RFC output bound of `(2^32 - 1) * 32` bytes and any stricter leaf limits. [RFC 8018 § 5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) · [ABC HMAC-SHA-256](../../mac/hmac-sha256/README.md)

Use this profile when the file, protocol, or deployed system requires PBKDF2 with the SHA-256 PRF. Match the PRF identifier, password byte encoding, salt, iteration count and output length. The PBKDF2 parameters in PKCS #5 default to HMAC-SHA-1 when the PRF field is absent. Generate a fresh random salt for each new record and cap the work derived from stored or remote parameters. PBKDF2 uses little memory and is broadly interoperable. Increasing iterations adds computation while keeping memory requirements per guess low. Where the format permits a choice, compare [Argon2id](../argon2id/README.md) and [scrypt](../scrypt/README.md). [PKCS #5 parameters](https://www.rfc-editor.org/rfc/rfc8018.html#appendix-A.2) · [NIST SP 800-132 for storage applications](https://csrc.nist.gov/pubs/sp/800/132/final)

## Implementations and assurance

Portable Rust `derive(password, salt, iterations, output)` takes a `NonZeroU32` iteration count and caller-owned mutable output. A prepared HMAC context reuses key-pad states across the PRF calls. The other language leaves document their entry points, admission checks and tests. RFC 7914 § 11 supplies examples, including a two-block, 80,000-iteration case. [Rust source and vectors](impl/rust/tests/vectors.rs) · [All 11 languages](impl/README.md) · [RFC test vectors](https://www.rfc-editor.org/rfc/rfc7914.html#section-11)

Lean replays the portable x86-64 Rust derive path from pinned Charon LLBC and composes it with the checked HMAC and SHA-256 operations. It checks validation order, the block and PRF loops, XOR and output writes, and output preservation on validation errors. The single-iteration result discharges both provider calls in the concrete scrypt proof. Exact source correspondence for other languages, target leakage and erasure remain open. [Lean proof and scope](spec/README.md) · [Pinned replay](../../../../tools/verification/pbkdf2/README.md) · [scrypt proof](../scrypt/spec/README.md#concrete-pbkdf2-composition)

## Benchmark

Rust 1.92.0 release builds on Windows x64 measured a 32-byte output at 4,096 iterations. With a 32-byte password, the median moved from 3.401 ms to 1.916 ms across nine measured calls after adopting prepared HMAC. With a 4,096-byte password the medians were 3.405 ms and 1.916 ms. Choose deployed costs based on the actual resource and latency constraints. [Rust benchmark command](spec/README.md) · [Cross-language measurements](../../../../docs/plan/portfolio-verification.md#measured-performance) · [Benchmark methods](../../../../tools/benchmarks/README.md)
