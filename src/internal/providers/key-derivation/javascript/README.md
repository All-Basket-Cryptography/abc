# JavaScript key derivation

[KDF profiles](../README.md) · [KDF family](../../../../crypto/kdf/README.md)

Import `derive` from the selected profile's `impl/javascript/index.mjs`. The Node.js
runtime supplies hash and HMAC primitives through OpenSSL. The KMAC profiles use
ABC's [JavaScript KMAC core](../../sponge/javascript/keccak-profiles.mjs). Inputs
are byte arrays and the result is a fresh `Uint8Array`.

| Construction | Entry parameters |
| --- | --- |
| Counter-mode HMAC | `derive(key, fixedInfo, length)` |
| One-Step hash and X9.63 | `derive(secret, info, length)` |
| One-Step HMAC | `derive(secret, info, salt, length)` |
| TLS Expand-Label | `derive(secret, label, context, length)` |
| KMAC KDF | `derive(key, label, context, length)` |

Run from the repository root with Node 24.12.0. Load the
[ABC environment](../../../../../tools/build/README.md#windows-local-storage)
first on Windows.

```sh
node src/internal/providers/key-derivation/check-ecmascript.mjs javascript src/internal/providers/key-derivation/vectors.txt
node src/internal/providers/key-derivation/check-ecmascript.mjs javascript src/internal/providers/key-derivation/vectors.txt --bench
```

The runner calls all 20 public SDKs. Benchmark CSV reports requested output
bytes, repetitions, and elapsed nanoseconds after import and warmup.
