// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcExtendedCrypto",
    products: [.library(name: "AbcExtendedCrypto", targets: ["AbcExtendedCrypto"])],
    targets: [
        .systemLibrary(name: "CAbcExtendedOpenSSL", path: "swift/Sources/CAbcExtendedOpenSSL", pkgConfig: "libcrypto"),
        .target(name: "AbcExtendedCrypto", dependencies: ["CAbcExtendedOpenSSL"], path: "swift/Sources/AbcExtendedCrypto"),
    ]
)
