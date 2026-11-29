# AES AEAD provider for JavaScript

[AES authenticated encryption](../README.md) · [Shared core](core.mjs)

Select the algorithm's module, such as [AES-128-CCM](../../../../crypto/aead/aes128-ccm/impl/javascript/index.mjs), and call `seal(key, nonce, aad, plaintext)` or `open` with the same key, nonce, associated data and packet. Inputs are `Uint8Array`. Seal returns ciphertext followed by a full 16-byte tag. Authentication failure returns `null`.

Use a unique 12-byte nonce for each encryption under a key. The selected algorithm fixes the key width and payload limit. The core uses the intrinsic byte-view boundary and Node 24 with OpenSSL. It clears mutable plaintext buffers it owns after copying the authenticated result. JIT, provider memory and target leakage have separate evidence. [Node CCM mode](https://nodejs.org/download/release/v24.12.0/docs/api/crypto.html#ccm-mode)

```sh
node src/internal/providers/aes-aead/check-ecmascript.mjs javascript src/internal/providers/aes-aead/vectors.txt
```
