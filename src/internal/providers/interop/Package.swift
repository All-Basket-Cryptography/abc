// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcInterop",
    products: [.library(name: "AbcInterop", targets: ["AbcInterop"])],
    targets: [
        .systemLibrary(name: "CAbcInteropOpenSSL", path: "swift/Sources/CAbcInteropOpenSSL",
                       pkgConfig: "libcrypto"),
        .target(name: "CAbcInterop", dependencies: ["CAbcInteropOpenSSL"],
                path: "c", sources: ["interop.c", "keccak_core.c"], publicHeadersPath: "."),
        .target(name: "AbcInterop", dependencies: ["CAbcInterop"],
                path: "swift/Sources/AbcInterop"),
    ]
)
