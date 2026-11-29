// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AbcSignatureVerification",
    products: [.library(name: "AbcSignatureVerification", targets: ["AbcSignatureVerification"])],
    targets: [
        .systemLibrary(name: "CAbcSignatureOpenSSL", path: "swift/Sources/CAbcSignatureOpenSSL",
                       pkgConfig: "libcrypto"),
        .target(name: "CAbcSignatureVerification", dependencies: ["CAbcSignatureOpenSSL"],
                path: "c", sources: ["signature_verification.c"], publicHeadersPath: "."),
        .target(name: "AbcSignatureVerification", dependencies: ["CAbcSignatureVerification"],
                path: "swift/Sources/AbcSignatureVerification"),
    ]
)
