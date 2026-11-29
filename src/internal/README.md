# Shared cryptographic internals

[Source guide](../README.md) · [Cryptographic algorithms](../crypto/README.md)

| Directory | Purpose |
| --- | --- |
| [Inputs](inputs/README.md) | Common byte and word input handling used by public entry points. |
| [Providers](providers/README.md) | Dependency pins, adapters, shared cores, and their conformance fixtures. |

Public imports and language build instructions start at each algorithm's `impl/`
index. Algorithm entry points sharing a construction delegate to a single core
within their language. Changes to a shared core should be exercised through the
affected algorithm APIs.
