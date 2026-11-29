# XChaCha in Swift

[Provider overview and interoperability fixtures](../README.md) · [Stream profile](../../../cipher/xchacha20/README.md) · [AEAD profile](../../../aead/xchacha20-poly1305/README.md)

Add `AbcXChaChaSwift` as a local Swift package and import `AbcXChaChaSwift`. `XChaCha.xor(key:nonce:counter:input:)` takes a `UInt32` initial block counter. `XChaCha.seal(key:nonce:aad:plaintext:)` returns `ciphertext || tag`. `XChaCha.open(key:nonce:aad:packet:)` returns an optional byte array and throws for invalid API inputs. Both profiles require a 32-byte key and 24-byte nonce. The Swift package derives the subkey in Swift and composes the repository's Swift ChaCha20 and ChaCha20-Poly1305 libraries.

```sh
swift run --package-path src/crypto/providers/xchacha/swift --scratch-path .abc/swift-xchacha \
  --configuration release -Xswiftc -warnings-as-errors abc-xchacha-kat src/crypto/providers/xchacha/vectors.txt
```
