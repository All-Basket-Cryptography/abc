// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcXChaChaSwift",
    platforms: [.macOS(.v13)],
    products: [.library(name: "AbcXChaChaSwift", targets: ["AbcXChaChaSwift"])],
    dependencies: [
        .package(path: "../../../cipher/chacha20/impl/swift/AbcChaCha20Swift"),
        .package(path: "../../../aead/chacha20-poly1305/impl/swift/AbcChaCha20Poly1305Swift"),
    ],
    targets: [
        .target(name: "AbcXChaChaSwift", dependencies: [
            .product(name: "AbcChaCha20Swift", package: "abcchacha20swift"),
            .product(name: "AbcChaCha20Poly1305Swift", package: "abcchacha20poly1305swift"),
        ]),
        .executableTarget(name: "abc-xchacha-kat", dependencies: ["AbcXChaChaSwift"]),
    ]
)
