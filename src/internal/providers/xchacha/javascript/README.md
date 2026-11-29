# XChaCha provider for JavaScript

[XChaCha portfolio](../README.md) · [Shared core](core.mjs) · [Qualification](../../../../../docs/plan/xchacha-qualification.md)

Use [XChaCha20](../../../../crypto/cipher/xchacha20/impl/javascript/index.mjs) for `xor(key, nonce, counter, input)` and [XChaCha20-Poly1305](../../../../crypto/aead/xchacha20-poly1305/impl/javascript/index.mjs) for `seal(key, nonce, aad, plaintext)` and `open`. Inputs are `Uint8Array` and the initial counter is a uint32 value. Seal returns the packet with the appended 16-byte tag. Open returns `null` on authentication failure.

The shared HChaCha20 implementation uses JavaScript and calls Node/OpenSSL for the payload and AEAD operations. The checker covers byte views with nonzero offsets, detached buffers and invalid counters.

```sh
node src/internal/providers/xchacha/check-ecmascript.mjs javascript src/internal/providers/xchacha/vectors.txt
```
