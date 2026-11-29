# SHAKE256

[Hash functions](../README.md) · [Implementations](impl/README.md)

SHAKE256 is a FIPS 202 extendable-output function. It absorbs bytes into a
Keccak sponge at a 136-byte rate and squeezes as many bytes as the caller
requests. Byte-aligned padding starts with `0x1f`. For an output of `d` bits,
NIST lists `min(d/2, 256)` bits of collision strength, or 128 bits for a
32-byte output. Outputs requested
for the same message share a prefix. Use protocol-defined output lengths
and separate roles with the prescribed domain mechanism, such as cSHAKE
customization when specified. [FIPS 202 § 6.2 and Appendix A](https://doi.org/10.6028/NIST.FIPS.202) · [SP 800-185](https://doi.org/10.6028/NIST.SP.800-185)

## API

The Rust crate exposes `xof(input, output)` for a caller-owned output slice.
For incremental use, absorb bytes with `Shake256::update`, consume the
absorber with `finalize`, and request blocks or shorter pieces with
`Reader::read`. Multiple reads continue from the current cursor and an
empty read preserves it. The 11 language entries give corresponding
one-shot and streaming APIs where supported. [Rust package](impl/rust/Cargo.toml) · [Shared permutation](../keccak-p1600/README.md) · [Fixed-output SHA3-256](../sha3-256/README.md)

## Verification

The pinned Charon and Lean replay covers Rust initialization, absorption,
padding, finalization, the reader cursor, and one-shot `xof`. Finite input
and read partitions produce the FIPS bit sponge output, including across
rate boundaries. Native tests include known answers and late-output
comparisons with independent output. [Specification](spec/README.md) · [Source replay](../../../../tools/verification/keccak/README.md) · [Rust vectors](impl/rust/tests/vectors.rs)

```sh
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-shake256
python -B tools/verification/keccak/check_wrappers.py --negative-controls
```

## Benchmarks and open work

Measure both input length and requested output length. A longer read may
cross additional sponge blocks and exercise different cursor paths. The
roadmap includes checking more language implementations and profiling the
resulting binaries under the intended output patterns.
[Paired Keccak benchmark](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
