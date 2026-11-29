# Poly1305

[Message authentication codes](../README.md) · [Implementations](impl/README.md)

Poly1305 produces a 16-byte tag with a one-time 32-byte key. It clamps the
low half of the key, treats each block of up to 16 bytes as a little-endian
integer with an appended one bit, and updates a polynomial accumulator
modulo `2^130 - 5`. It adds the high half of the key modulo `2^128` to
form the tag. Supply a fresh and unpredictable one-time key for each
message. ChaCha20-Poly1305 derives this key from a nonce unique under the
encryption key, while
HMAC-SHA-256 supports a reusable key under its own protocol rules.
[RFC 8439 §§ 2.5–2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5) · [Original Poly1305-AES paper](https://doi.org/10.1007/11502760_3) · [ChaCha20-Poly1305](../../aead/chacha20-poly1305/README.md) · [HMAC-SHA-256](../hmac-sha256/README.md)

## API

The Rust crate accepts a fixed `[u8; 32]` key for one-shot `authenticate`
or `Poly1305::new`. `update` consumes ordered chunks and `finalize`
consumes the state to return `[u8; 16]`. The portable Rust core uses five
26-bit limbs and masked final reduction. The language index describes
all 11 APIs, including other arithmetic layouts and package boundaries.
[Rust package](impl/rust/Cargo.toml) · [Language APIs](impl/README.md)

## Verification

Pinned Charon/Aeneas and Lean cover the constructor, buffering, arbitrary
chunk partitions, final reduction and serialization, and the public one-shot
tag against RFC 8439. The Rust suite checks the RFC example and reduction
vectors, including split points. The independent Python oracle exercises
the polynomial recurrence. The ECMAScript radix model checks selected
carry bounds under declared assumptions. [Specification and scope](spec/README.md) · [Source replay](../../../../tools/verification/poly1305/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [Python oracle](spec/verify.py)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-poly1305
python -B src/crypto/mac/poly1305/spec/verify.py
```

## Benchmarks and open work

The paired Rust benchmark tracks public 1-byte and larger-message cases
separately. The documented Windows x64 runs measured 64-byte one-shot
tag medians of 35.2–36.2 ns for the candidate and 41.7–43.1 ns for its
baseline. The 1-byte medians moved in the other direction. The roadmap
includes remaining language, runtime leakage and memory-handling evidence.
[Recorded measurement](spec/README.md#rust-streaming-benchmark) · [Benchmark reproduction](../../../../tools/benchmarks/README.md#paired-poly1305-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
