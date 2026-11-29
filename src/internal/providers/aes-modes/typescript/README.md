# TypeScript AES modes

[Shared profiles](../README.md) · [JavaScript provider](../javascript/README.md)

Import the selected profile from its `impl/typescript/index.mts` entry.
The typed SDK uses the same native Node.js cryptography and first-party
composition as the JavaScript SDK. The independent TypeScript entry points
are exercised using Node.js 24.12.0's native type stripping.

```sh
node src/internal/providers/aes-modes/typescript/check.mts src/internal/providers/aes-modes/vectors.txt
node src/internal/providers/aes-modes/typescript/check.mts src/internal/providers/aes-modes/vectors.txt --bench
```
