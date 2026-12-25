# Native Rust Ed25519

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#rust)

`abc-ed25519` exposes pure RFC 8032 Ed25519 over raw byte arrays.
`public_key` derives a 32-byte public key from a 32-byte seed. `sign` accepts
the same seed and signs the supplied message bytes, returning a 64-byte
signature. `verify_strict` accepts a raw public key, message and signature.
It requires canonical RFC 8032 encodings for the public key and the
signature's `R` point and applies Dalek's strict verification policy.
`validate_public_key` checks the canonical encoding, curve decoding and
small-order rejection during public key import.
[RFC 8032 § 5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1)

Enable the `os-rng` feature to use `generate_seed()`. It returns a
`Zeroizing<[u8; 32]>` from the OS random source and propagates entropy
errors. Pass the seed to the existing raw `public_key` and `sign`
functions. [Rust OS entropy](../../../../random/os-rng/impl/rust/README.md)

This is a `no_std` research SDK built directly on `ed25519-dalek` 3.0.0 and `curve25519-dalek` 5.1.0,
with default features disabled and `zeroize` enabled. The upstream signing
key zeroizes its internal seed on drop. The caller retains ownership of
the supplied seed. The standalone manifest and lock reuse the repository's
pinned upstream provider sources. [Dalek 3.0.0 source](https://docs.rs/crate/ed25519-dalek/3.0.0/source/)

| Upstream crate | Version | Crate archive SHA-256 |
| --- | --- | --- |
| `ed25519-dalek` | `3.0.0` | `6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de` |
| `curve25519-dalek` | `5.1.0` | `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f` |
| `ed25519` | `3.0.0` | `29fcf32e6c73d1079f83ab4d782de2d81620346a5f38c6237a86a22f8368980a` |
| `sha2` | `0.11.3` | `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c` |
| `zeroize` | `1.8.2` | `b97154e67e32c85465826e8bcc1c59429aaaf107c1e4a9e53c8d8ccd5eff88d0` |

The Dalek archive records upstream commit `07bef73ff85998a206cd2cea7f2605c801d0d1c9`
and carries the BSD-3-Clause license. The lock records the full dependency set.
[Pinned upstream tree](https://github.com/dalek-cryptography/curve25519-dalek/tree/07bef73ff85998a206cd2cea7f2605c801d0d1c9/ed25519-dalek)
Curve25519 is at 5.1.0 or later because of
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), an arithmetic
fault in the AVX-512 backend of earlier releases.

## Reproduction

Use Rust 1.92.0 and an existing Cargo cache. The final `--include-ignored`
also runs the interoperability test. Make the OpenSSL CLI available on
`PATH` or select its executable with `ABC_ED25519_OPENSSL`.

```sh
cargo +1.92.0 test --release --locked --offline \
  --manifest-path src/crypto/signature/ed25519/impl/rust/Cargo.toml \
  --target-dir .abc/ed25519-native -- --include-ignored --nocapture
```

The Windows x64 run passed three RFC 8032 known-answer vectors and strict
rejection cases with Rust 1.92.0. OpenSSL 3.5.4 independently agreed on
three public keys and deterministic signatures for messages of 1, 257
and 4,097 bytes, with verification in both directions. The OpenSSL test
encodes its synthetic fixtures with RFC 8410 DER. That Windows run used `ed25519-dalek` 2.2.0. The 3.0.0 update passed the same
vectors, rejection cases and OpenSSL interoperability test on Linux x86_64 with
Rust 1.92.0. Exact source refinement
and compiled-target leakage assurance remain open.
[RFC 8032 § 7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) · [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html)
