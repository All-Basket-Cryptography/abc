// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcAesModeExtensions",
    products: [.library(name: "AbcAesModeExtensions", targets: ["AbcAesModeExtensions"])],
    targets: [
        .systemLibrary(name: "CAbcAesModeExtensionsOpenSSL",
                       path: "swift/Sources/CAbcAesModeExtensionsOpenSSL", pkgConfig: "libcrypto"),
        .target(name: "CAbcAesModeExtensions", dependencies: ["CAbcAesModeExtensionsOpenSSL"],
                path: "c", sources: ["aes_mode_extensions.c"], publicHeadersPath: "."),
        .target(name: "AbcAesModeExtensions", dependencies: ["CAbcAesModeExtensions"],
                path: "swift/Sources/AbcAesModeExtensions"),
    ]
)
