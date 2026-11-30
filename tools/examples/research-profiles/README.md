# Secret-bearing research examples

[Research examples](../README.md) · [Algorithm implementations and SDKs](../../../src/crypto/README.md)

This standalone, unpublished Rust package demonstrates two application-level
compositions using pinned upstream providers.

[`sealed_message`](src/sealed_message.rs) uses RustCrypto ChaCha20-Poly1305
0.10.1 for transient in-process encryption with associated data. A sealing
context gets a fresh key from the platform RNG and owns the nonce sequence.
Opening handles authenticate ciphertext and associated data with that key.
[ABC ChaCha20-Poly1305 implementations](../../../src/crypto/aead/chacha20-poly1305/README.md) · [RFC 8439 vectors](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2)

[`wallet`](src/wallet.rs) uses ed25519-dalek 2.2.0 to sign a challenge.
Its transcript binds a fixed domain label, an ASCII application identifier,
a 32-byte nonce, and length-prefixed operation bytes. The verifying
application owns freshness, replay tracking, and authorization.
[ABC Ed25519 implementations](../../../src/crypto/signature/ed25519/README.md) · [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)

## Run the checks

Use Rust 1.92.0 from the repository root. On Windows, load the
[ABC environment](../../build/README.md#windows-local-storage) first.

```sh
cargo +1.92.0 fetch --manifest-path tools/examples/research-profiles/Cargo.toml --locked
cargo +1.92.0 test --manifest-path tools/examples/research-profiles/Cargo.toml --locked --offline
```

The checks cover RFC vectors, entropy failure, nonce exhaustion, and changes
to ciphertext or signed fields. The [lockfile](Cargo.lock) records the
provider versions. Functional refinement, platform leakage evidence, and
independent production approval remain open.
