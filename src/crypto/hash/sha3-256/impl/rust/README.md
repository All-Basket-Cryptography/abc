# SHA3-256 in Rust

[Implementations](../README.md) · [Algorithm guide / 演算法指南](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#rust)

`abc-sha3-256` exposes `digest(&[u8]) -> [u8; 32]` for byte-aligned messages. It
uses the 136-byte rate, Keccak-p[1600, 24], and the SHA-3 domain separator.
The domain separator gives SHA3-256 different digests from legacy Keccak-256.
[FIPS 202, sections 3 through 6](https://csrc.nist.gov/pubs/fips/202/final)

The implementation uses `no_std`, safe Rust and the shared portable Rust
Keccak-p[1600,24] implementation. The source refinement links the one-shot byte
API to the FIPS bit sponge on the checked x86-64 Rust model. Compiled timing and
production qualification remain separate. [Specification and evidence](../../spec/README.md)

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-sha3-256
```

Known answers include the NIST 0-bit and 1600-bit examples. Boundary vectors were
calculated with Python `hashlib.sha3_256` backed by OpenSSL 3.0.21, using byte
`i % 251` at each input position `i`. [NIST empty-message example](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA3-256_Msg0.pdf)
[NIST 1600-bit example](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA3-256_1600.pdf)
