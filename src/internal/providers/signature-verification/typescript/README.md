# TypeScript signature verification

[Signature verification providers](../README.md) · [Public signature SDKs](../../../../crypto/signature/README.md)

The typed SDKs call the shared Node.js provider with `Uint8Array`
inputs and return a `boolean`. Node.js 24.12.0 runs the `.mts` entry
points using native type stripping. The provider declarations are
available to TypeScript consumers.

```sh
node src/internal/providers/signature-verification/typescript/check.mts src/internal/providers/signature-verification/vectors.txt
```

Pass `--bench` for CSV output.
