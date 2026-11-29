// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcExtendedCrypto",
    products: [
        .library(name: "AbcExtendedCrypto", targets: ["AbcExtendedCrypto"]),
        .executable(name: "abc-extended-kat", targets: ["ExtendedKAT"]),
    ],
    targets: [
        .systemLibrary(name: "CAbcExtendedOpenSSL", pkgConfig: "libcrypto"),
        .target(name: "AbcExtendedCrypto", dependencies: ["CAbcExtendedOpenSSL"]),
        .executableTarget(name: "ExtendedKAT", dependencies: ["AbcExtendedCrypto"]),
    ]
)
