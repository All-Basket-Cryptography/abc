# AES AEAD in TypeScript

[Provider index](../README.md) · [Implementation](core.mts)

Use Node 24 and import `seal(profile, key, nonce, aad, plaintext)` and
`open(profile, key, nonce, aad, packet)`. Inputs are byte views. Seal
returns ciphertext followed by a full 16-byte tag. Open returns `null`
for authentication failure. Use a unique 12-byte nonce per encryption
under a key. The profile specifies key width and the CCM payload limit.
The wrapper uses the intrinsic byte-view validation and Node/OpenSSL.
It clears mutable plaintext buffers it owns after the authenticated result
is copied. JIT, provider memory and target leakage have separate evidence.
[Node CCM mode](https://nodejs.org/download/release/v24.12.0/docs/api/crypto.html#ccm-mode)

```sh
node src/crypto/providers/aes-aead/check-ecmascript.mjs typescript src/crypto/providers/aes-aead/vectors.txt
```
