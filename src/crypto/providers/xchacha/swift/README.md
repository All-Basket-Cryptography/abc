# XChaCha in Swift

[Provider overview and interoperability fixtures](../README.md) · [Stream profile](../../../cipher/xchacha20/README.md) · [AEAD profile](../../../aead/xchacha20-poly1305/README.md)

Add `AbcXChaChaSwift` as a local Swift package and import `AbcXChaChaSwift`. `XChaCha.xor(key:nonce:counter:input:)` takes a `UInt32` initial block counter. `XChaCha.seal(key:nonce:aad:plaintext:)` returns `ciphertext || tag`. `XChaCha.open(key:nonce:aad:packet:)` returns an optional byte array and throws for invalid API inputs. Both profiles require a 32-byte key and 24-byte nonce. The Swift package derives the subkey in Swift and composes the repository's Swift ChaCha20 and ChaCha20-Poly1305 libraries.

```sh
swift run --package-path src/crypto/providers/xchacha/swift --scratch-path .abc/swift-xchacha \
  --configuration release -Xswiftc -warnings-as-errors abc-xchacha-kat src/crypto/providers/xchacha/vectors.txt
```

以 SwiftPM 加入 `AbcXChaChaSwift`。串流介面要求 `UInt32` 計數器，認證解密的結果是可選位元組陣列，無效參數會拋出例外。本方案以 Swift 實作子金鑰衍生並重用專案內的 Swift ChaCha20 和 Poly1305。
