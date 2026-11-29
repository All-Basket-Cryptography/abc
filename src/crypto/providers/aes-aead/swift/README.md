# AES-CCM and AES-192-GCM in Swift

[Provider index](../README.md) · [Swift implementation](Sources/AbcAesAead/AesAead.swift) · [SwiftPM package](Package.swift)

The Swift library calls OpenSSL EVP with distinct CCM and GCM sequences.
CCM declares the total payload length before associated data. Opening
releases bytes after the provider accepts the tag, including for a
zero-byte message. `seal` returns ciphertext followed by 16 tag bytes.
Use a unique 12-byte nonce under the same AES key.

```sh
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
swift run --package-path src/crypto/providers/aes-aead/swift --scratch-path .abc/swift-aes-aead --configuration release abc-aes-aead-kat src/crypto/providers/aes-aead/vectors.txt
```

此套件提供四個 Swift AEAD 入口。CCM 在輸入 AAD 前宣告完整資料長度。
解密只有通過認證後才回傳結果。請依相同金鑰下 nonce 唯一的規則使用。
