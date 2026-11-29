# Ed25519 in JavaScript

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#javascript)

The per-profile entry point is [`ed25519.mjs`](ed25519.mjs). Node OpenSSL derives keys and evaluates signatures. Noble checks the public point encoding and small-order policy.

Derive, sign or verify Pure Ed25519 with a 32-byte seed, 32-byte encoded public key and 64-byte signature. Verification rejects noncanonical and small-order A/R, and out-of-range S.

Use the pinned [provider setup](../../../../../internal/providers/ecmascript/README.md), then run this command from the repository root.

```sh
node --test src/crypto/signature/ed25519/impl/javascript/ed25519.test.mjs
```

The RFC test checks exact signatures and rejects malformed encodings and wrong messages.

Provider source refinement, compiled-code leakage and deployment targets remain outside the checked evidence. [RFC 8032 §§ 5.1 and 7.1](https://www.rfc-editor.org/rfc/rfc8032.html)
