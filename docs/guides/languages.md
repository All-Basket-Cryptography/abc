# Implementation languages

The [extended portfolio](../../src/crypto/providers/extended/README.md) has another 20 profiles with entries in these same 11 languages. 同樣 11 種語言的新增方案請參閱擴充索引。

The [four additional AES AEAD profiles](../../src/crypto/providers/aes-aead/README.md) also list their 11 language APIs. 新 AES 認證加密方案的語言介面請查閱其索引。

The [XChaCha language index](../../src/crypto/providers/xchacha/README.md) links raw and authenticated encryption APIs in all 11 languages. XChaCha 串流與認證加密的語言入口皆列於該頁。

[Guides](README.md) · [Algorithm families](../../src/crypto/README.md) · [繁體中文入口](../i18n/zh-Hant/README.md)

ABC maintains the 20 portfolio profiles across 11 languages. Each link leads to the language-specific implementation and its API, build and test instructions. The separate auxiliary Keccak permutation also has language leaves. Use the [qualification matrix](../plan/multi-language-qualification.md) to check whether a particular path is a portable core, a runtime provider, or a binding, and to locate its evidence.

依語言開啟各演算法的實作頁，查看 API、工具鏈、安裝條件與驗證。共用算法設計與文獻在上層演算法指南，形式化證據各有明示的來源、provider 與平台範圍。

[C](#c) · [C++ (cpp)](#c-cpp) · [C# (csharp)](#c-csharp) · [Go](#go) · [Java](#java) · [JavaScript](#javascript) · [Kotlin](#kotlin) · [Python](#python) · [Rust](#rust) · [Swift](#swift) · [TypeScript](#typescript)

## C

Use the documented C compiler and ABI. Provider-backed variants may need headers and a native library.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/c/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/c/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/c/README.md), [X25519](../../src/crypto/agreement/x25519/impl/c/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/c/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/c/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/c/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/c/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/c/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/c/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/c/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/c/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/c/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/c/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/c/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/c/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/c/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/c/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/c/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/c/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/c/README.md)

## C++ (cpp)

Use the leaf's C++ standard and linker. Some leaves use separately pinned native providers.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/cpp/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/cpp/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/cpp/README.md), [X25519](../../src/crypto/agreement/x25519/impl/cpp/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/cpp/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/cpp/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/cpp/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/cpp/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/cpp/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/cpp/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/cpp/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/cpp/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/cpp/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/cpp/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/cpp/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/cpp/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/cpp/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/cpp/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/cpp/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/cpp/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/cpp/README.md)

## C# (csharp)

Use the pinned .NET SDK and provider packages where specified. Check the supported target and runtime.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/csharp/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/csharp/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/csharp/README.md), [X25519](../../src/crypto/agreement/x25519/impl/csharp/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/csharp/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/csharp/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/csharp/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/csharp/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/csharp/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/csharp/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/csharp/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/csharp/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/csharp/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/csharp/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/csharp/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/csharp/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/csharp/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/csharp/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/csharp/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/csharp/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/csharp/README.md)

## Go

Use the Go version and module workflow recorded by the leaf. A provider may require an isolated module or cache.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/go/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/go/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/go/README.md), [X25519](../../src/crypto/agreement/x25519/impl/go/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/go/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/go/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/go/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/go/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/go/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/go/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/go/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/go/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/go/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/go/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/go/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/go/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/go/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/go/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/go/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/go/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/go/README.md)

## Java

Use the JDK and build command named by the leaf. Different JVM providers can have different platform requirements.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/java/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/java/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/java/README.md), [X25519](../../src/crypto/agreement/x25519/impl/java/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/java/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/java/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/java/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/java/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/java/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/java/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/java/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/java/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/java/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/java/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/java/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/java/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/java/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/java/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/java/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/java/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/java/README.md)

## JavaScript

Use the documented Node version for conformance. Browser-capable portable paths and Node-native paths have separate support.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/javascript/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/javascript/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/javascript/README.md), [X25519](../../src/crypto/agreement/x25519/impl/javascript/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/javascript/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/javascript/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/javascript/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/javascript/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/javascript/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/javascript/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/javascript/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/javascript/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/javascript/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/javascript/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/javascript/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/javascript/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/javascript/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/javascript/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/javascript/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/javascript/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/javascript/README.md)

## Kotlin

Use the Kotlin compiler, JDK and provider versions recorded by the leaf. Android package support has separate evidence.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/kotlin/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/kotlin/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/kotlin/README.md), [X25519](../../src/crypto/agreement/x25519/impl/kotlin/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/kotlin/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/kotlin/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/kotlin/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/kotlin/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/kotlin/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/kotlin/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/kotlin/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/kotlin/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/kotlin/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/kotlin/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/kotlin/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/kotlin/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/kotlin/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/kotlin/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/kotlin/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/kotlin/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/kotlin/README.md)

## Python

Use the interpreter and locked providers named by the leaf. Language source and the PyO3 package are different integration routes.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/python/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/python/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/python/README.md), [X25519](../../src/crypto/agreement/x25519/impl/python/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/python/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/python/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/python/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/python/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/python/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/python/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/python/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/python/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/python/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/python/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/python/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/python/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/python/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/python/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/python/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/python/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/python/README.md)

## Rust

Start with Rust 1.92.0 and the shared workspace where applicable. Standalone provider and formal extraction toolchains have their own pins.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/rust/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/rust/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/rust/README.md), [X25519](../../src/crypto/agreement/x25519/impl/rust/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/rust/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/rust/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/rust/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/rust/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/rust/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/rust/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/rust/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/rust/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/rust/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/rust/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/rust/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/rust/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/rust/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/rust/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/rust/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/rust/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/rust/README.md)

## Swift

Use the Swift and native-provider versions recorded by the leaf. Hosted portfolio evidence uses macOS arm64.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/swift/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/swift/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/swift/README.md), [X25519](../../src/crypto/agreement/x25519/impl/swift/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/swift/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/swift/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/swift/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/swift/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/swift/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/swift/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/swift/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/swift/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/swift/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/swift/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/swift/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/swift/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/swift/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/swift/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/swift/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/swift/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/swift/README.md)

## TypeScript

Use the TypeScript compiler and Node runtime named by the leaf. Check whether the supported entry targets a browser or Node.

- Authenticated encryption / 認證加密 — [AES-256-GCM](../../src/crypto/aead/aes256-gcm/impl/typescript/README.md), [ChaCha20-Poly1305](../../src/crypto/aead/chacha20-poly1305/impl/typescript/README.md)
- Key agreement / 金鑰協議 — [ML-KEM-768](../../src/crypto/agreement/ml-kem-768/impl/typescript/README.md), [X25519](../../src/crypto/agreement/x25519/impl/typescript/README.md)
- Ciphers / 底層密碼 — [AES-256](../../src/crypto/cipher/aes256/impl/typescript/README.md), [ChaCha20](../../src/crypto/cipher/chacha20/impl/typescript/README.md)
- Hashes and XOFs / 雜湊與 XOF — [BLAKE2b](../../src/crypto/hash/blake2b/impl/typescript/README.md), [Keccak-p[1600,24]](../../src/crypto/hash/keccak-p1600/impl/typescript/README.md), [SHA-256](../../src/crypto/hash/sha256/impl/typescript/README.md), [SHA3-256](../../src/crypto/hash/sha3-256/impl/typescript/README.md), [SHA-512](../../src/crypto/hash/sha512/impl/typescript/README.md), [SHAKE256](../../src/crypto/hash/shake256/impl/typescript/README.md)
- Key derivation / 金鑰衍生 — [Argon2id](../../src/crypto/kdf/argon2id/impl/typescript/README.md), [HKDF-SHA-256](../../src/crypto/kdf/hkdf-sha256/impl/typescript/README.md), [PBKDF2-HMAC-SHA-256](../../src/crypto/kdf/pbkdf2-hmac-sha256/impl/typescript/README.md), [scrypt](../../src/crypto/kdf/scrypt/impl/typescript/README.md)
- Message authentication / 訊息認證 — [HMAC-SHA-256](../../src/crypto/mac/hmac-sha256/impl/typescript/README.md), [Poly1305](../../src/crypto/mac/poly1305/impl/typescript/README.md)
- Signatures / 數位簽章 — [ECDSA P-256/SHA-256](../../src/crypto/signature/ecdsa-p256-sha256/impl/typescript/README.md), [Ed25519](../../src/crypto/signature/ed25519/impl/typescript/README.md), [ML-DSA-65](../../src/crypto/signature/ml-dsa-65/impl/typescript/README.md)

## Packaged research SDKs

The [SHA-256 SDK index](../../src/crypto/hash/sha256/sdk/README.md) records language packages and their native boundaries. [Build setup](../../tools/build/README.md) lists common prerequisites.
