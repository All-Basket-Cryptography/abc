# Swift key derivation

[Profile guide](../README.md) · [Public products](../../../../crypto/Package.swift) · [Vectors](../vectors.txt)

Select the profile's library product from the ABC Swift package.
The one-shot Swift derivation functions consume byte arrays. They use
OpenSSL `libcrypto` for the hash and HMAC primitive and the shared
[Swift KMAC implementation](../../sponge/swift/README.md).

```sh
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
python -B -m tools.compatibility.portfolio.key_derivation --languages swift --output .abc/kdf-swift-vectors
python -B -m tools.benchmarks.key_derivation --languages swift --output .abc/kdf-swift-benchmark
```
