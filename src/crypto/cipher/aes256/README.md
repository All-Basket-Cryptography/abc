# AES-256 block cipher

[Symmetric cipher primitives](../README.md) · [Language implementations](impl/README.md) · [Specification and proof](spec/README.md)

AES-256 transforms one 128-bit block under a 256-bit key. Key expansion
produces 60 32-bit words. The cipher applies an initial key addition,
13 complete rounds of substitution, shifting, mixing and key addition,
then a round without column mixing. Decryption uses the corresponding
inverse operations. [FIPS 197 §§4–5](https://csrc.nist.gov/pubs/fips/197/final) · [Daemen and Rijmen's Rijndael proposal](https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/aes-development/rijndael-ammended.pdf)

## Integration and trade-offs

The portable Rust API constructs `Aes256` from 32 key bytes and
encrypts or decrypts a mutable 16-byte block. This API is useful for
reviewed modes and for studying S-box arithmetic, the column-major
state and key schedules. For application messages, use the enclosing
protocol's AEAD, such as [AES-256-GCM](../../aead/aes256-gcm/README.md),
which includes authentication and nonce rules. [Rust API](impl/rust/src/lib.rs)

Language entries describe portable implementations and provider routes
such as C/C++ AES instructions, JVM SunJCE, .NET and Apple
CommonCrypto. Hardware can improve throughput. Provider availability,
CPU feature checks, key setup overhead and the implementation's
secret-dependent memory behavior matter for selection. Compare two
measurements only when the mode, operation and key reuse match.
[Provider and target evidence](../../../../docs/plan/aes-curves-and-block-evidence.md)

## Evidence and measurements

Lean connects the S-box and inverse, all 60 schedule words and both
14-round operations of the portable x86-64 Rust source to FIPS 197
for arbitrary fixed-width keys and blocks. The replay relies on
the reviewed lowering and standard-library models. This functional result
gives a block contract to the GCM source proof. The hardware paths,
compiled leakage and secret erasure need their own evidence.
[Source replay](../../../../tools/verification/aes256/README.md) · [NIST AES validation vectors](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program/Block-Ciphers)

In the Windows x64 portfolio run on Intel Core i7-12700K with Node
24.12.0 and OpenSSL 3.5.4, the medians for one block including key setup
were 20.68 µs for JavaScript, 21.26 µs for TypeScript and 2.39 µs for
the direct Node OpenSSL comparison. A bulk workload with retained
keys measures a different application cost. [Raw results](../../../../docs/status/portfolio-benchmark-node24-windows.json) · [Benchmark reproduction](../../../../tools/benchmarks/README.md)
