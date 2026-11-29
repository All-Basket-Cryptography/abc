# JavaScript signature verification

[Signature verification providers](../README.md) · [Public signature SDKs](../../../../crypto/signature/README.md)

Node.js 24.12.0 supplies RSA and ECDSA through `node:crypto`. The shared
implementation imports the fixed-width public key as a JWK, and uses
`ieee-p1363` for raw ECDSA signatures. Inputs are `Uint8Array` values.

Run the conformance replay from the repository root.

```sh
node src/internal/providers/signature-verification/javascript/check.mjs src/internal/providers/signature-verification/vectors.txt
```

Pass `--bench` for CSV output. [Node.js crypto API](https://nodejs.org/docs/latest-v24.x/api/crypto.html)
