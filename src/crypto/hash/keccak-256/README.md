# KECCAK-256

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The digest takes arbitrary bytes, including the empty message. Use the exact format's hash identifier.
The legacy domain byte is 0x01, as used in Ethereum. SHA3-256 uses the FIPS domain byte 0x06.
Rust's `digest_parts` hashes several slices as one byte sequence without
allocating a concatenated input.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[Keccak specification summary](https://keccak.team/keccak_specs_summary.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
