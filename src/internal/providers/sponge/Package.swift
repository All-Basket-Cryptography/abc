// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcSponge",
    platforms: [.macOS(.v13)],
    products: [.library(name: "AbcSponge", targets: ["AbcSponge"])],
    dependencies: [.package(path: "../../../crypto/hash/keccak-p1600/impl/swift/AbcKeccakP1600Swift")],
    targets: [
        .target(name: "AbcSponge", dependencies: [
            .product(name: "AbcKeccakP1600Swift", package: "abckeccakp1600swift"),
        ], path: "swift"),
    ]
)
