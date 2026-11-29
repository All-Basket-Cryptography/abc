// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcCrypto",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "AbcSha224", targets: ["AbcSha224"]),
        .library(name: "AbcSha384", targets: ["AbcSha384"]),
        .library(name: "AbcSha512224", targets: ["AbcSha512224"]),
        .library(name: "AbcSha512256", targets: ["AbcSha512256"]),
        .library(name: "AbcSha3224", targets: ["AbcSha3224"]),
        .library(name: "AbcSha3384", targets: ["AbcSha3384"]),
        .library(name: "AbcSha3512", targets: ["AbcSha3512"]),
        .library(name: "AbcShake128", targets: ["AbcShake128"]),
        .library(name: "AbcBlake2s", targets: ["AbcBlake2s"]),
        .library(name: "AbcHmacSha384", targets: ["AbcHmacSha384"]),
        .library(name: "AbcHmacSha512", targets: ["AbcHmacSha512"]),
        .library(name: "AbcHmacSha3256", targets: ["AbcHmacSha3256"]),
        .library(name: "AbcHmacSha3512", targets: ["AbcHmacSha3512"]),
        .library(name: "AbcHkdfSha384", targets: ["AbcHkdfSha384"]),
        .library(name: "AbcHkdfSha512", targets: ["AbcHkdfSha512"]),
        .library(name: "AbcPbkdf2HmacSha384", targets: ["AbcPbkdf2HmacSha384"]),
        .library(name: "AbcPbkdf2HmacSha512", targets: ["AbcPbkdf2HmacSha512"]),
        .library(name: "AbcAes128", targets: ["AbcAes128"]),
        .library(name: "AbcAes192", targets: ["AbcAes192"]),
        .library(name: "AbcAes128Gcm", targets: ["AbcAes128Gcm"]),
        .library(name: "AbcAes192Gcm", targets: ["AbcAes192Gcm"]),
        .library(name: "AbcAes128Ccm", targets: ["AbcAes128Ccm"]),
        .library(name: "AbcAes192Ccm", targets: ["AbcAes192Ccm"]),
        .library(name: "AbcAes256Ccm", targets: ["AbcAes256Ccm"]),
        .library(name: "AbcXchacha20", targets: ["AbcXchacha20"]),
        .library(name: "AbcXchacha20Poly1305", targets: ["AbcXchacha20Poly1305"]),
    ],
    dependencies: [
        .package(path: "../internal/providers/extended"),
        .package(path: "../internal/providers/aes-aead"),
        .package(path: "../internal/providers/xchacha"),
    ],
    targets: [
        .target(name: "AbcSha224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha224/impl/swift"),
        .target(name: "AbcSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha384/impl/swift"),
        .target(name: "AbcSha512224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha512-224/impl/swift"),
        .target(name: "AbcSha512256", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha512-256/impl/swift"),
        .target(name: "AbcSha3224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-224/impl/swift"),
        .target(name: "AbcSha3384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-384/impl/swift"),
        .target(name: "AbcSha3512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-512/impl/swift"),
        .target(name: "AbcShake128", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/shake128/impl/swift"),
        .target(name: "AbcBlake2s", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/blake2s/impl/swift"),
        .target(name: "AbcHmacSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha384/impl/swift"),
        .target(name: "AbcHmacSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha512/impl/swift"),
        .target(name: "AbcHmacSha3256", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha3-256/impl/swift"),
        .target(name: "AbcHmacSha3512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha3-512/impl/swift"),
        .target(name: "AbcHkdfSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/hkdf-sha384/impl/swift"),
        .target(name: "AbcHkdfSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/hkdf-sha512/impl/swift"),
        .target(name: "AbcPbkdf2HmacSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/pbkdf2-hmac-sha384/impl/swift"),
        .target(name: "AbcPbkdf2HmacSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/pbkdf2-hmac-sha512/impl/swift"),
        .target(name: "AbcAes128", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "cipher/aes128/impl/swift"),
        .target(name: "AbcAes192", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "cipher/aes192/impl/swift"),
        .target(name: "AbcAes128Gcm", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "aead/aes128-gcm/impl/swift"),
        .target(name: "AbcAes192Gcm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes192-gcm/impl/swift"),
        .target(name: "AbcAes128Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes128-ccm/impl/swift"),
        .target(name: "AbcAes192Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes192-ccm/impl/swift"),
        .target(name: "AbcAes256Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes256-ccm/impl/swift"),
        .target(name: "AbcXchacha20", dependencies: [
            .product(name: "AbcXChaChaSwift", package: "xchacha"),
        ], path: "cipher/xchacha20/impl/swift"),
        .target(name: "AbcXchacha20Poly1305", dependencies: [
            .product(name: "AbcXChaChaSwift", package: "xchacha"),
        ], path: "aead/xchacha20-poly1305/impl/swift"),
    ]
)
