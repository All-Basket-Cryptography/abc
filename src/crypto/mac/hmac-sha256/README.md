# HMAC-SHA-256

[Message authentication codes](../README.md) · [Implementations](impl/README.md)

HMAC-SHA-256 computes a 32-byte authentication tag from a reusable secret
key and a message. A key longer than 64 bytes is first hashed with SHA-256.
The resulting key material is padded to 64 bytes and XORed with separate
inner and outer pad constants. The outer hash authenticates the inner
digest. Use HMAC for a protocol that names this MAC or uses it as a PRF,
such as HKDF-SHA-256 or PBKDF2-HMAC-SHA-256. Follow the protocol's tag length
and verification rules. Protect the key and any prepared key state.
[RFC 2104 §§ 2–5](https://www.rfc-editor.org/rfc/rfc2104.html#section-2) · [RFC 4231 vectors](https://www.rfc-editor.org/rfc/rfc4231.html#section-4)

## API

Rust offers one-shot `authenticate(key, input)` and `HmacSha256::new`,
`update` and consuming `finalize`. The `prepared-key` feature adds `fork`
for an independent copy of the current state. JavaScript and TypeScript
offer reusable same-key contexts with `reset` and `digest`. The Rust model
admits keys up to `2^61 - 1` bytes and messages up to `2^61 - 1 - 64` bytes
to reserve the inner pad block. The language index identifies API and
packaging differences. [Rust package](impl/rust/Cargo.toml) · [JavaScript API](impl/javascript/README.md) · [TypeScript API](impl/typescript/README.md)

## Verification

The pinned Rust refinement links HMAC normalization, streaming and final
tags to the verified SHA-256 model. The prepared-state proof checks arbitrary
admissible chunk partitions and preservation on length rejection. The Rust
prepared-key copy is also checked in the PBKDF2 proof. RFC 4231 vectors
exercise the public interface. [Specification and prepared model](spec/README.md) · [Rust refinement](impl/rust/formal/HmacRefinement.lean) · [Reproduction](../../../../tools/verification/hmac-hkdf/README.md) · [Rust vectors](impl/rust/tests/vectors.rs)

```sh
python -B src/lean/check.py hmac
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-hmac-sha256
```

## Benchmarks and open work

For performance comparisons, choose the workload that matches your use.
The public-input benchmark separates one-shot construction from reuse of
an already prepared key. The roadmap includes direct ECMAScript source
refinement, other language links, compiled leakage and erasure evidence.
[Paired benchmark](../../../../tools/benchmarks/README.md#paired-sha-256-and-hmac-key-state-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md) · [SHA-256](../../hash/sha256/README.md) · [HKDF-SHA-256](../../kdf/hkdf-sha256/README.md) · [PBKDF2-HMAC-SHA-256](../../kdf/pbkdf2-hmac-sha256/README.md)
