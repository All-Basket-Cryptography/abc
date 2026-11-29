# TypeScript interoperability profiles

[Profile catalog](../README.md) · [JavaScript provider](../javascript/README.md)

Import the requested profile's `impl/typescript/index.mts` facade with
Node.js 24. It adds concrete `Uint8Array`, `number`, and `bigint`
types to the shared JavaScript provider. The runtime and error handling
match that provider. The TypeScript test invokes the public TypeScript
facades against the same published and supplemental vectors.

```sh
node src/internal/providers/interop/typescript/check.mts src/internal/providers/interop/vectors.txt
node src/internal/providers/interop/typescript/check.mts src/internal/providers/interop/vectors.txt --bench
```
