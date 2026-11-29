// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcAesAead",
    products: [.library(name: "AbcAesAead", targets: ["AbcAesAead"])],
    targets: [
        .systemLibrary(name: "CAbcAesAeadOpenSSL", path: "swift/Sources/CAbcAesAeadOpenSSL", pkgConfig: "libcrypto"),
        .target(name: "AbcAesAead", dependencies: ["CAbcAesAeadOpenSSL"], path: "swift/Sources/AbcAesAead"),
    ]
)
