# Extended JavaScript profiles

[Extended portfolio](../README.md) · [Public entry point](core.mjs) · [Qualification](../../../../../docs/plan/extended-qualification.md)

Import the ES module in Node 24 and select the exact profile ID. `digest`, `authenticate`, `hkdf`, `pbkdf2`, `aesBlock`, `seal` and `openAuthenticated` accept `Uint8Array` views. They use Node/OpenSSL primitives, with a bounded RFC 5869 HMAC expansion for HKDF. Shared and detached input buffers are rejected by the ABC view boundary. Fixed-size inputs are checked before transforming them.

AES-128-GCM packets append a 16-byte tag. On failed authentication `openAuthenticated` returns `null` and clears temporary plaintext buffers held by the wrapper. Use a fresh 12-byte nonce per encryption under one key. Runtime copies and compiled side-channel properties have their own evidence.

```sh
node src/crypto/providers/extended/check-ecmascript.mjs javascript src/crypto/providers/extended/vectors.txt
```

Append a profile ID to select its vector rows. The checker also exercises
byte-view boundaries.
