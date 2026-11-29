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

使用 Node 的原生 GCM 與 CCM。共用測試包括空明文、變更標籤和
byte-view 邊界。相同金鑰下不得重複 nonce，認證失敗會回傳 `null`。
