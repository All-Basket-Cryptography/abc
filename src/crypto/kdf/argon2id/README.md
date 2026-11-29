# Argon2id v1.3

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md)

## Construction and application

Argon2id derives a raw tag by filling a memory matrix of 1 KiB blocks over one or more passes, then hashing a combination of the final lane blocks. Its first two slices in the first pass use data-independent addressing. The remaining slices use data-dependent addressing. BLAKE2b supplies initial hashing and the variable-length hash used to initialize blocks and generate tags. This profile uses version 1.3, encoded as `0x13`. [RFC 9106 §§ 3.1–3.6](https://www.rfc-editor.org/rfc/rfc9106.html#section-3) · [ABC BLAKE2b](../../hash/blake2b/README.md)

Typical uses are password verification and deriving encryption keys from passphrases. Memory cost raises the resources needed for many guesses, while the verifier also pays that cost per invocation. Set memory, pass count and concurrency budgets on the deployment host. Generate a fresh random salt for each new record and preserve the algorithm, version and cost parameters. RFC 9106 uses a 16-byte salt in both recommended profiles. ABC returns raw tag bytes. The application owns PHC string formatting, constant-time tag comparison and migration of password records. [RFC 9106 parameter selection](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) · [RFC 9106 security considerations](https://www.rfc-editor.org/rfc/rfc9106.html#section-7)

## Implementations and assurance

- The portable Rust and Go cores accept caller-owned output and workspace. Rust `Parameters::new(memory_kib, iterations, lanes)` validates parameters, `workspace_blocks()` reports the rounded matrix size, and `derive` accepts password, salt, optional secret and associated data. The Rust core encodes the original memory request in the prehash, rounds working blocks down to a multiple of four times the lane count, and requires at least eight salt bytes and four tag bytes, subject to width and slice limits. Rust computes lanes serially according to the specified slice dependencies. [Rust source](impl/rust/src/lib.rs) · [Go usage and tests](impl/go/README.md)
- Other language leaves use scoped provider adapters. For example, C, C++ and Swift call OpenSSL, Java and Kotlin use Bouncy Castle, and JavaScript and TypeScript use Node's linked OpenSSL. Each leaf describes its budget and provider scratch-space ownership. [All 11 languages and build paths](impl/README.md)
- Lean 4.31.0 checks matrix rounding, initial and fill indices, and reference-column arithmetic in the bounds model. Rust reproduces the RFC intermediate checkpoints and final tag with secret and associated data. The Rust comparison covers 110 OpenSSL cases, including multi-lane runs, nonaligned memory requests and tags longer than 64 bytes. [Lean model](spec/Argon2idBounds.lean) · [Replay](spec/README.md#conformance) · [RFC test vector](https://www.rfc-editor.org/rfc/rfc9106.html#section-5.3)

## Benchmark and follow-up

With 1,024 KiB, two passes, one lane and a 32-byte tag, the public portfolio benchmark measured approximately 2.36 ms median per call for JavaScript, TypeScript and direct Node OpenSSL on Windows x64, Intel Core i7-12700K, Node 24.12.0 and OpenSSL 3.5.4. The three paths share a provider. The Go leaf also records a caller-owned-workspace workload. [Raw results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#profile-portfolio-benchmark) · [Go benchmark](impl/go/README.md)

Research priorities are source refinement from BLAKE2b through compression, lane scheduling and the tag, and separate analysis of provider allocation, data-dependent addressing and workspace erasure. Integration measurements should include peak memory at expected concurrency. [Verification portfolio](../../../../docs/plan/portfolio-verification.md) · [Biryukov, Dinu and Khovratovich, Argon2 design preprint](https://eprint.iacr.org/2015/430) · [RFC and errata](https://www.rfc-editor.org/info/rfc9106/)
