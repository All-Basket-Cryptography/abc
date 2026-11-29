// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcPortfolioChecks",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "abc-extended-kat", targets: ["ExtendedKAT"]),
        .executable(name: "abc-aes-aead-kat", targets: ["AesAeadKAT"]),
        .executable(name: "abc-xchacha-kat", targets: ["XChaChaKAT"]),
    ],
    dependencies: [.package(path: "../../../../src/crypto")],
    targets: [
        .executableTarget(name: "ExtendedKAT", dependencies: [
            .product(name: "AbcSha224", package: "crypto"),
            .product(name: "AbcSha384", package: "crypto"),
            .product(name: "AbcSha512224", package: "crypto"),
            .product(name: "AbcSha512256", package: "crypto"),
            .product(name: "AbcSha3224", package: "crypto"),
            .product(name: "AbcSha3384", package: "crypto"),
            .product(name: "AbcSha3512", package: "crypto"),
            .product(name: "AbcShake128", package: "crypto"),
            .product(name: "AbcBlake2s", package: "crypto"),
            .product(name: "AbcHmacSha384", package: "crypto"),
            .product(name: "AbcHmacSha512", package: "crypto"),
            .product(name: "AbcHmacSha3256", package: "crypto"),
            .product(name: "AbcHmacSha3512", package: "crypto"),
            .product(name: "AbcHkdfSha384", package: "crypto"),
            .product(name: "AbcHkdfSha512", package: "crypto"),
            .product(name: "AbcPbkdf2HmacSha384", package: "crypto"),
            .product(name: "AbcPbkdf2HmacSha512", package: "crypto"),
            .product(name: "AbcAes128", package: "crypto"),
            .product(name: "AbcAes192", package: "crypto"),
            .product(name: "AbcAes128Gcm", package: "crypto"),
        ]),
        .executableTarget(name: "AesAeadKAT", dependencies: [
            .product(name: "AbcAes192Gcm", package: "crypto"),
            .product(name: "AbcAes128Ccm", package: "crypto"),
            .product(name: "AbcAes192Ccm", package: "crypto"),
            .product(name: "AbcAes256Ccm", package: "crypto"),
        ]),
        .executableTarget(name: "XChaChaKAT", dependencies: [
            .product(name: "AbcXchacha20", package: "crypto"),
            .product(name: "AbcXchacha20Poly1305", package: "crypto"),
        ]),
    ]
)
