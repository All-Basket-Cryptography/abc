# AES-CCM and AES-192-GCM in Swift

Select the algorithm-specific library product from the [ABC Swift package](../../../../crypto/Package.swift). The vector executable builds and calls the same public products from a separate Swift package.

[Provider index](../README.md) · [Swift implementation](Sources/AbcAesAead/AesAead.swift) · [Backend SwiftPM package](../Package.swift)

The Swift library calls OpenSSL EVP with distinct CCM and GCM sequences.
CCM declares the total payload length before associated data. Opening
releases bytes after the provider accepts the tag, including for a
zero-byte message. `seal` returns ciphertext followed by 16 tag bytes.
Use a unique 12-byte nonce under the same AES key.

```sh
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
swift run --package-path tools/compatibility/portfolio/swift --scratch-path .abc/swift-aes-aead --configuration release abc-aes-aead-kat src/internal/providers/aes-aead/vectors.txt
```
