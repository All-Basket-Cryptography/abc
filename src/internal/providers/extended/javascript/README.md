# Extended JavaScript providers

[Extended portfolio](../README.md) · [Shared core](core.mjs) · [Qualification](../../../../../docs/plan/extended-qualification.md)

Import the module in the algorithm directory, such as [SHA-224](../../../../crypto/hash/sha224/impl/javascript/index.mjs) or [AES-128-GCM](../../../../crypto/aead/aes128-gcm/impl/javascript/index.mjs). The algorithm fixes the profile and exposes only its operations. Inputs are `Uint8Array`.

The core uses Node 24 and OpenSSL primitives, with a bounded RFC 5869 HMAC expansion for HKDF. The ABC view boundary rejects shared and detached input buffers.

AES-128-GCM packets append a 16-byte tag. `open` returns `null` on authentication failure. Use a unique 12-byte nonce for each encryption under a key.

```sh
node src/internal/providers/extended/check-ecmascript.mjs javascript src/internal/providers/extended/vectors.txt
```

Append a profile ID to select its vector rows. The checker calls the algorithm's public module.
