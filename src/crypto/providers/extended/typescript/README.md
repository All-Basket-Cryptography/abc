# Extended TypeScript profiles

[Extended portfolio](../README.md) · [Public entry point](core.mts) · [Qualification](../../../../../docs/plan/extended-qualification.md)

Import the ES module in Node 24 and select the exact profile ID. `digest`, `authenticate`, `hkdf`, `pbkdf2`, `aesBlock`, `seal` and `openAuthenticated` accept byte views. They use Node/OpenSSL primitives, with a bounded RFC 5869 HMAC expansion for HKDF. Shared and detached input buffers are rejected by the ABC view boundary. Fixed-size inputs are checked before transforming them.

AES-128-GCM packets append a 16-byte tag. On failed authentication `openAuthenticated` returns `null` and clears temporary plaintext buffers held by the wrapper. Use a fresh 12-byte nonce per encryption under one key. Runtime copies and compiled side-channel properties have their own evidence.

```sh
node src/crypto/providers/extended/check-ecmascript.mjs typescript src/crypto/providers/extended/vectors.txt
```

需要 Node 24。輸入使用 `Uint8Array`，驗證失敗時回傳 `null`，由呼叫端負責每把金鑰的 nonce 唯一性。驗證程式可選擇指定方案，重跑固定向量和 byte-view 邊界。
