# XChaCha in Swift

Select the algorithm-specific library product from the [ABC Swift package](../../../../crypto/Package.swift). The vector executable builds and calls the same public products from a separate Swift package.

[Provider overview and interoperability fixtures](../README.md) · [Stream profile](../../../../crypto/cipher/xchacha20/README.md) · [AEAD profile](../../../../crypto/aead/xchacha20-poly1305/README.md)

Add `AbcXChaChaSwift` as a local Swift package and import `AbcXChaChaSwift`. `XChaCha.xor(key:nonce:counter:input:)` takes a `UInt32` initial block counter. `XChaCha.seal(key:nonce:aad:plaintext:)` returns `ciphertext || tag`. `XChaCha.open(key:nonce:aad:packet:)` returns an optional byte array and throws for invalid API inputs. Both profiles require a 32-byte key and 24-byte nonce. The Swift package derives the subkey in Swift and composes the repository's Swift ChaCha20 and ChaCha20-Poly1305 libraries.

```sh
swift run --package-path tools/compatibility/portfolio/swift --scratch-path .abc/swift-xchacha \
  --configuration release abc-xchacha-kat src/internal/providers/xchacha/vectors.txt
```
