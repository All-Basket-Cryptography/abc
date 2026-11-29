// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcKeyDerivation",
    platforms: [.macOS(.v13)],
    products: [.library(name: "AbcKeyDerivation", targets: ["AbcKeyDerivation"])],
    dependencies: [.package(path: "../sponge")],
    targets: [
        .systemLibrary(name: "CAbcKeyDerivationOpenSSL", path: "swift/Sources/CAbcKeyDerivationOpenSSL",
                       pkgConfig: "libcrypto"),
        .target(name: "AbcKeyDerivation", dependencies: [
            "CAbcKeyDerivationOpenSSL", .product(name: "AbcSponge", package: "sponge"),
        ], path: "swift/Sources/AbcKeyDerivation"),
    ]
)
