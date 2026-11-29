# XChaCha in TypeScript

[Provider and vectors](../README.md) · [Qualification](../../../../../docs/plan/xchacha-qualification.md)

Import `xor`, `seal`, or `open` from [`core.mts`](core.mts). The typed API accepts `Uint8Array` views. `xor(key, nonce, counter, input)` validates the counter as uint32. `seal(key, nonce, aad, plaintext)` returns ciphertext and the appended 16-byte tag. `open(key, nonce, aad, packet)` returns `Buffer | null`. The TypeScript HChaCha20 core uses Node's OpenSSL provider for the inner operations.

```sh
node src/crypto/providers/xchacha/check-ecmascript.mjs typescript src/crypto/providers/xchacha/vectors.txt
```

介面接受 `Uint8Array`。認證解密會回傳 `Buffer | null`，串流介面在開始運算前檢查 32 位元計數器範圍。上方指令以 Node 的 TypeScript 執行支援重現測試。
