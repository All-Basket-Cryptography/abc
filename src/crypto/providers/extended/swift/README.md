# Extended Swift profiles

[Extended portfolio](../README.md) · [SwiftPM package](Package.swift) · [GitHub macOS workflow](../../../../../.github/workflows/openssl-profiles-independent-swift.yml)

The `AbcExtendedCrypto` library directly calls the system OpenSSL `libcrypto` API through Swift's C import. Use Swift 6.1.2 and `pkg-config` with OpenSSL 3.x. Select the exact profile for `digest`, `authenticate`, `hkdf`, `pbkdf2` and `aesBlock`. The `seal` and `open` methods operate on an AES-128-GCM packet with a 12-byte nonce and an appended 16-byte tag. An authentication failure returns `nil`. Use a unique nonce for each message under one key.

```sh
export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig"
swift run --package-path src/crypto/providers/extended/swift --configuration release \
  -Xswiftc -warnings-as-errors abc-extended-kat src/crypto/providers/extended/vectors.txt
```

The installed OpenSSL provider version is printed by the runner. Swift array copies and compiled leakage require separate evidence.

Swift 套件直接呼叫 OpenSSL C API。向量消費端以 release 設定編譯並核對 20 種方案的輸出，手機平台仍需各自的測試。
