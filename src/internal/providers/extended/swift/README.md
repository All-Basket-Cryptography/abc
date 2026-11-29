# Extended Swift profiles

Select the algorithm-specific library product from the [ABC Swift package](../../../../crypto/Package.swift). The vector executable builds and calls the same public products from a separate Swift package.

[Extended portfolio](../README.md) · [Backend SwiftPM package](../Package.swift) · [GitHub macOS workflow](../../../../../.github/workflows/openssl-profiles-independent-swift.yml)

The `AbcExtendedCrypto` library directly calls the system OpenSSL `libcrypto` API through Swift's C import. Use Swift 6.1.2 and `pkg-config` with OpenSSL 3.x. Select the exact profile for `digest`, `authenticate`, `hkdf`, `pbkdf2` and `aesBlock`. The `seal` and `open` methods operate on an AES-128-GCM packet with a 12-byte nonce and an appended 16-byte tag. An authentication failure returns `nil`. Use a unique nonce for each message under one key.

```sh
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
swift run --package-path tools/compatibility/portfolio/swift --scratch-path .abc/swift-extended --configuration release \
  abc-extended-kat src/internal/providers/extended/vectors.txt
```

The release-mode consumer checks all 20 profiles. The macOS workflow
also records the OpenSSL version. Mobile platform behavior, Swift array
copies and compiled leakage require separate evidence.
