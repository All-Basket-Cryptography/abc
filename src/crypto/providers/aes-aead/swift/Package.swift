// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcAesAead",
    products: [
        .library(name: "AbcAesAead", targets: ["AbcAesAead"]),
        .executable(name: "abc-aes-aead-kat", targets: ["AesAeadKAT"]),
    ],
    targets: [
        .systemLibrary(name: "CAbcAesAeadOpenSSL", pkgConfig: "libcrypto"),
        .target(name: "AbcAesAead", dependencies: ["CAbcAesAeadOpenSSL"]),
        .executableTarget(name: "AesAeadKAT", dependencies: ["AbcAesAead"]),
    ]
)
