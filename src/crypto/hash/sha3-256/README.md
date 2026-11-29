# SHA3-256

[Hash functions](../README.md) · [Implementations](impl/README.md)

SHA3-256 produces a fixed 32-byte digest using the FIPS 202 sponge over
Keccak-p[1600,24]. It absorbs input at a 136-byte rate, leaving a 512-bit
capacity, and applies the byte-aligned domain padding beginning with `0x06`.
Use it when the protocol specifies a fixed SHA-3 digest. NIST lists 128-bit
collision strength and 256-bit preimage strength for SHA3-256. Its domain
padding determines the wire output. [FIPS 202 §§ 4–6 and Table 4](https://doi.org/10.6028/NIST.FIPS.202)

## API

The `abc-sha3-256` Rust crate exposes the allocation-free, byte-oriented
`digest(message) -> [u8; 32]`. The 11 ABC language entries document their own
APIs and package boundaries. The shared Keccak helper implements the common
permutation and rate-block absorption. Use SHAKE256 for a protocol that
explicitly requests extendable output. [Rust package](impl/rust/Cargo.toml) · [Keccak helper](../keccak-p1600/README.md) · [SHAKE256](../shake256/README.md)

## Verification

Lean checks the byte encoding and connects the portable Rust digest path to
the FIPS bit sponge through the pinned Charon permutation and wrapper
models. The padding proof includes the tail where the domain and terminal
bits occupy the same byte. Known-answer and boundary tests exercise the
public API. [Encoding model](spec/Sha3Encoding.lean) · [Source replay](../../../../tools/verification/keccak/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [NIST validation resources](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha3-256
python -B tools/verification/keccak/check_wrappers.py --negative-controls
```

## Benchmarks and open work

The public benchmark checks output against Node OpenSSL and measures the
complete one-shot call, including allocation. Use the same runtime, workload
and provider to reproduce it. The roadmap includes source correspondence for
other language paths and emitted-code, timing, and target performance
qualification. [Hash benchmark reproduction](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
