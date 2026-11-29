# C++ key derivation

[Profile guide](../README.md) · [Public vectors](../vectors.txt)

Include the selected leaf `impl/cpp/` header and compile
[`key_derivation.cpp`](key_derivation.cpp) with the shared
[C++ KMAC and Keccak core](../../sponge/cpp/README.md). Link OpenSSL 3
`libcrypto` for SHA-2, SHA-3, and HMAC. The interfaces take byte spans
and return newly allocated derived key bytes.

```sh
python -B src/internal/providers/key-derivation/cpp/check.py --ubsan
python -B src/internal/providers/key-derivation/cpp/check.py --benchmark
```
