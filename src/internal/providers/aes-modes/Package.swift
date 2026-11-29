// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcAesModes",
    products: [.library(name: "AbcAesModes", targets: ["AbcAesModes"])],
    targets: [
        .systemLibrary(name: "CAbcAesModesOpenSSL", path: "swift/Sources/CAbcAesModesOpenSSL",
                       pkgConfig: "libcrypto"),
        .target(name: "CAbcAesModes", dependencies: ["CAbcAesModesOpenSSL"],
                path: "c", sources: ["aes_modes.c"], publicHeadersPath: "."),
        .target(name: "AbcAesModes", dependencies: ["CAbcAesModes"],
                path: "swift/Sources/AbcAesModes"),
    ]
)
