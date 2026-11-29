# XChaCha in JavaScript

[Provider and vectors](../README.md) · [Qualification](../../../../../docs/plan/xchacha-qualification.md)

Import `xor`, `seal`, or `open` from [`core.mjs`](core.mjs) in Node.js. Inputs are `Uint8Array` views. The initial counter for `xor(key, nonce, counter, input)` is a uint32-valued number. `seal(key, nonce, aad, plaintext)` returns the combined packet. `open(key, nonce, aad, packet)` returns a `Buffer` or `null` for failed authentication. HChaCha20 runs in JavaScript and Node's OpenSSL provider performs the payload and AEAD operations.

```sh
node src/crypto/providers/xchacha/check-ecmascript.mjs javascript src/crypto/providers/xchacha/vectors.txt
```

The checker also tests array views with a nonzero offset, detached buffers
and invalid counter values.
