# SHA-512

[Hash functions](../README.md) · [Implementations](impl/README.md)

SHA-512 is the full 64-byte SHA-2 digest. It processes 128-byte blocks with
64-bit arithmetic, an 80-word schedule, and a 128-bit big-endian bit-length
field in the padding. Use it when a format names SHA-512 or needs its full
output. NIST lists a 256-bit collision strength for the full digest. The
separately specified SHA-512/256 variant uses its own initialization and
32-byte output. [FIPS 180-4 §§ 4–6](https://doi.org/10.6028/NIST.FIPS.180-4) · [FIPS 202 Table 4](https://doi.org/10.6028/NIST.FIPS.202)

## API

The `abc-sha512` Rust crate exposes `digest(input)` and a streaming `Sha512`
with `new`, `update`, and consuming `finalize`. The byte API admits at most
`2^125 - 1` bytes and preserves state on an overlength update. The 11 language
entries describe their result representation, buffer behavior, and package
names. Use SHA-256 when the protocol specifies the smaller SHA-2 digest.
[Rust package](impl/rust/Cargo.toml) · [Language APIs](impl/README.md) · [SHA-256](../sha256/README.md)

## Verification

The x86-64 Rust proof uses pinned Charon LLBC and Lean to check compression,
stream initialization, accepted and rejected updates, both final padding
paths, digest serialization and the public one-shot wrapper. The independent
vector suite exercises `abc`, the empty message and split points near final
block boundaries. Other lanes also include model evidence for the Go
schedule ring, C length counter, or split-word arithmetic where applicable.
[Specification](spec/README.md) · [Source replay](../../../../tools/verification/sha512/README.md) · [Rust vectors](impl/rust/tests/vectors.rs) · [NIST validation resources](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha512
python -B tools/verification/sha512/check_api_source.py --negative-controls
```

## Benchmarks and open work

Performance depends on word operations, platform dispatch and message size.
Use the recorded public-input measurements for reproducible comparisons.
The roadmap includes further language source correspondence and qualification
of compiled binaries and leakage on selected targets.
[Benchmark reproduction](../../../../tools/benchmarks/README.md#javascript-and-typescript-hashes) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
