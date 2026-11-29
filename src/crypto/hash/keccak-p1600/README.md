# Keccak-p[1600,24]

[Hash functions](../README.md) · [Implementations](impl/README.md)

Keccak-p[1600,24] permutes a 1,600-bit state of 25 64-bit lanes in a 5×5
grid. Its 24 rounds apply theta, rho, pi, chi and iota. The ABC shared
absorption helper uses a 1,088-bit rate, which XORs a 136-byte block into
the first 17 lanes in little-endian order before applying the permutation.
Choose a complete sponge profile for a digest or XOF. The wrappers provide
the matching domain suffix, final padding and extraction rules.
[FIPS 202 §§ 3–6](https://doi.org/10.6028/NIST.FIPS.202) · [Keccak team's specification summary](https://keccak.team/keccak_specs_summary.html)

## API

The `abc-keccak-p1600` Rust package exposes `keccak_p1600(&mut [u64; 25])`
and `absorb_rate_block(&mut state, &[u8; 136])`. Both update the caller's
state. The shared implementations in 11 languages support the SHA3-256
and SHAKE256 profiles. Use a published profile or a separately reviewed
construction when incorporating this primitive into a protocol.
[Rust package](impl/rust/Cargo.toml) · [SHA3-256](../sha3-256/README.md) · [SHAKE256](../shake256/README.md)

## Verification

The pinned Charon/Lean replay checks all 24 Rust rounds on arbitrary lane
values, constant and layout correspondence, and arbitrary rate-block
absorption. Wrapper proofs add domain padding and squeezing. The helper
suites and child vectors exercise independent representations and output
boundaries. [Lean specification](spec/README.md) · [Source replay](../../../../tools/verification/keccak/README.md) · [Go tests](impl/go/keccak_test.go) · [Python tests](impl/python/test_keccak.py) · [Shared vectors](../../../../docs/status/sha3-256-shared-keccak-vectors.json)

```sh
python -B tools/verification/keccak/check_source.py --negative-controls
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-sha3-256 -p abc-shake256
```

## Benchmarks and open work

The paired benchmark measures the SHA3-256 and SHAKE256 wrappers on fixed
public workloads. The roadmap includes additional language-to-model links
and separate target leakage and timing qualification.
[Paired benchmark](../../../../tools/benchmarks/README.md#paired-sha-3-and-shake-measurements) · [Portfolio verification](../../../../docs/plan/portfolio-verification.md)
