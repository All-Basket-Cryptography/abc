# TypeScript key derivation

[KDF profiles](../README.md) · [KDF family](../../../../crypto/kdf/README.md)

Import the typed `derive` function from the selected profile's
`impl/typescript/index.mts`. This lane targets Node.js and implements the KDF
composition in TypeScript. It uses the runtime's OpenSSL hash and HMAC provider
and ABC's [TypeScript KMAC core](../../sponge/typescript/keccak-profiles.mts).

| Construction | Entry parameters |
| --- | --- |
| Counter-mode HMAC | `derive(key, fixedInfo, length)` |
| One-Step hash and X9.63 | `derive(secret, info, length)` |
| One-Step HMAC | `derive(secret, info, salt, length)` |
| TLS Expand-Label | `derive(secret, label, context, length)` |
| KMAC KDF | `derive(key, label, context, length)` |

Keys, secrets, labels, and contexts use `Uint8Array`. Lengths are integer byte
counts. Run from the repository root with Node 24.12.0. Load the
[ABC environment](../../../../../tools/build/README.md#windows-local-storage)
first on Windows.

```sh
node src/internal/providers/key-derivation/check-ecmascript.mjs typescript src/internal/providers/key-derivation/vectors.txt
node src/internal/providers/key-derivation/check-ecmascript.mjs typescript src/internal/providers/key-derivation/vectors.txt --bench
```

The runner calls all 20 public SDKs. Benchmark CSV reports requested output
bytes, repetitions, and elapsed nanoseconds after import and warmup.
