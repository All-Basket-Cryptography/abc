# Rust XChaCha20 and XChaCha20-Poly1305

[Provider guide](../README.md) · [Lean model](spec/README.md) · [Interoperability vectors](../vectors.txt)

The [XChaCha20](../../../../crypto/cipher/xchacha20/impl/rust/README.md) and [XChaCha20-Poly1305](../../../../crypto/aead/xchacha20-poly1305/impl/rust/README.md) crates share `abc-xchacha`, a `no_std` backend with `alloc`. Its entry points use a 32-byte key and a 24-byte nonce. `xor` applies the unauthenticated stream from a caller-supplied `u32` block counter. `seal` emits `ciphertext || tag`, and `open` yields an owned plaintext allocation once the full 16-byte tag verifies. Each raw or combined input is capped at `2^31 - 1` bytes, so sealing admits plaintext through `2^31 - 17` bytes. AAD has the same cap as raw input, independent of the payload.

The provider reuses ABC's portable [IETF ChaCha20](../../../../crypto/cipher/chacha20/impl/rust/README.md) and [ChaCha20-Poly1305](../../../../crypto/aead/chacha20-poly1305/impl/rust/README.md) implementations after deriving the subkey with HChaCha20. It zeroizes the local HChaCha state and derived key when they leave scope. Build commands use pinned Rust 1.92.0 and the checked-in lockfile.

```powershell
. ./tools/build/abc-env.ps1
cargo +1.92.0 test --workspace --release --locked --offline --manifest-path src/internal/providers/xchacha/rust/Cargo.toml
cargo +1.92.0 run --release --locked --offline --manifest-path src/internal/providers/xchacha/rust/Cargo.toml -p abc-xchacha-vectors --bin abc-xchacha-kat -- src/internal/providers/xchacha/vectors.txt
```

Allocate a unique nonce per key and use distinct keys for raw and authenticated protocols. XChaCha20-Poly1305 authenticates the associated data and the ciphertext together. Both profiles use the HChaCha20 derivation from the expired [IRTF XChaCha Internet-Draft, §§2.1–2.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) with the underlying primitives specified in [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439).
