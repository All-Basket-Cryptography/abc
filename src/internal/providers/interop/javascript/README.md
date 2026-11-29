# JavaScript interoperability profiles

[Profile catalog](../README.md)

Each algorithm's `impl/javascript/index.mjs` exports a byte-oriented API.
The shared implementation uses Node.js 24 and its OpenSSL digest, HMAC,
and PBKDF2 primitives. HKDF composes those HMAC operations. Legacy Keccak-256
uses ABC's existing full-round byte sponge with delimiter `0x01`, rate
136, and output length 32 bytes. [Node.js crypto](https://nodejs.org/docs/latest-v24.x/api/crypto.html) · [Keccak core](../../../../crypto/hash/keccak-p1600/impl/javascript/README.md)

Pass `Uint8Array` values and use `bigint` for OTP counters or Unix seconds.
OTP outputs contain six to eight ASCII decimal digits, including any
leading zeros. Invalid widths, OTP keys shorter than 16 bytes, factors
outside the unsigned 64-bit range, and out-of-range KDF parameters throw
before evaluating a cryptographic primitive.

```sh
node src/internal/providers/interop/javascript/check.mjs src/internal/providers/interop/vectors.txt
node src/internal/providers/interop/javascript/check.mjs src/internal/providers/interop/vectors.txt --bench
```
