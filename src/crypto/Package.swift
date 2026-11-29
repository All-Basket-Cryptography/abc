// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "AbcCrypto",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "AbcAes128Cfb8", targets: ["AbcAes128Cfb8"]),
        .library(name: "AbcAes192Cfb8", targets: ["AbcAes192Cfb8"]),
        .library(name: "AbcAes256Cfb8", targets: ["AbcAes256Cfb8"]),
        .library(name: "AbcAes128Cfb128", targets: ["AbcAes128Cfb128"]),
        .library(name: "AbcAes192Cfb128", targets: ["AbcAes192Cfb128"]),
        .library(name: "AbcAes256Cfb128", targets: ["AbcAes256Cfb128"]),
        .library(name: "AbcAes128Ofb", targets: ["AbcAes128Ofb"]),
        .library(name: "AbcAes192Ofb", targets: ["AbcAes192Ofb"]),
        .library(name: "AbcAes256Ofb", targets: ["AbcAes256Ofb"]),
        .library(name: "AbcAes128CbcCs1", targets: ["AbcAes128CbcCs1"]),
        .library(name: "AbcAes192CbcCs1", targets: ["AbcAes192CbcCs1"]),
        .library(name: "AbcAes256CbcCs1", targets: ["AbcAes256CbcCs1"]),
        .library(name: "AbcAes128CbcCs2", targets: ["AbcAes128CbcCs2"]),
        .library(name: "AbcAes192CbcCs2", targets: ["AbcAes192CbcCs2"]),
        .library(name: "AbcAes256CbcCs2", targets: ["AbcAes256CbcCs2"]),
        .library(name: "AbcAes128CbcCs3", targets: ["AbcAes128CbcCs3"]),
        .library(name: "AbcAes192CbcCs3", targets: ["AbcAes192CbcCs3"]),
        .library(name: "AbcAes256CbcCs3", targets: ["AbcAes256CbcCs3"]),
        .library(name: "AbcAes128Gmac", targets: ["AbcAes128Gmac"]),
        .library(name: "AbcAes192Gmac", targets: ["AbcAes192Gmac"]),
        .library(name: "AbcAes256Gmac", targets: ["AbcAes256Gmac"]),
        .library(name: "AbcRsa2048Pkcs1Sha256", targets: ["AbcRsa2048Pkcs1Sha256"]),
        .library(name: "AbcRsa2048Pkcs1Sha384", targets: ["AbcRsa2048Pkcs1Sha384"]),
        .library(name: "AbcRsa2048Pkcs1Sha512", targets: ["AbcRsa2048Pkcs1Sha512"]),
        .library(name: "AbcRsa2048PssSha256", targets: ["AbcRsa2048PssSha256"]),
        .library(name: "AbcRsa2048PssSha384", targets: ["AbcRsa2048PssSha384"]),
        .library(name: "AbcRsa2048PssSha512", targets: ["AbcRsa2048PssSha512"]),
        .library(name: "AbcRsa3072Pkcs1Sha256", targets: ["AbcRsa3072Pkcs1Sha256"]),
        .library(name: "AbcRsa3072Pkcs1Sha384", targets: ["AbcRsa3072Pkcs1Sha384"]),
        .library(name: "AbcRsa3072Pkcs1Sha512", targets: ["AbcRsa3072Pkcs1Sha512"]),
        .library(name: "AbcRsa3072PssSha256", targets: ["AbcRsa3072PssSha256"]),
        .library(name: "AbcRsa3072PssSha384", targets: ["AbcRsa3072PssSha384"]),
        .library(name: "AbcRsa3072PssSha512", targets: ["AbcRsa3072PssSha512"]),
        .library(name: "AbcRsa4096Pkcs1Sha256", targets: ["AbcRsa4096Pkcs1Sha256"]),
        .library(name: "AbcRsa4096PssSha512", targets: ["AbcRsa4096PssSha512"]),
        .library(name: "AbcEcdsaP384Sha256", targets: ["AbcEcdsaP384Sha256"]),
        .library(name: "AbcEcdsaP384Sha384", targets: ["AbcEcdsaP384Sha384"]),
        .library(name: "AbcEcdsaP384Sha512", targets: ["AbcEcdsaP384Sha512"]),
        .library(name: "AbcEcdsaP521Sha512", targets: ["AbcEcdsaP521Sha512"]),
        .library(name: "AbcEcdsaSecp256k1Sha256", targets: ["AbcEcdsaSecp256k1Sha256"]),
        .library(name: "AbcEcdsaP256Sha384", targets: ["AbcEcdsaP256Sha384"]),
        .library(name: "AbcSha1", targets: ["AbcSha1"]),
        .library(name: "AbcSm3", targets: ["AbcSm3"]),
        .library(name: "AbcRipemd160", targets: ["AbcRipemd160"]),
        .library(name: "AbcKeccak256", targets: ["AbcKeccak256"]),
        .library(name: "AbcHmacSha1", targets: ["AbcHmacSha1"]),
        .library(name: "AbcHmacSm3", targets: ["AbcHmacSm3"]),
        .library(name: "AbcHmacRipemd160", targets: ["AbcHmacRipemd160"]),
        .library(name: "AbcHmacSha224", targets: ["AbcHmacSha224"]),
        .library(name: "AbcHmacSha512224", targets: ["AbcHmacSha512224"]),
        .library(name: "AbcHmacSha512256", targets: ["AbcHmacSha512256"]),
        .library(name: "AbcHmacSha3224", targets: ["AbcHmacSha3224"]),
        .library(name: "AbcHmacSha3384", targets: ["AbcHmacSha3384"]),
        .library(name: "AbcHotpSha1", targets: ["AbcHotpSha1"]),
        .library(name: "AbcTotpSha1", targets: ["AbcTotpSha1"]),
        .library(name: "AbcTotpSha256", targets: ["AbcTotpSha256"]),
        .library(name: "AbcTotpSha512", targets: ["AbcTotpSha512"]),
        .library(name: "AbcPbkdf2HmacSha1", targets: ["AbcPbkdf2HmacSha1"]),
        .library(name: "AbcHkdfSha3256", targets: ["AbcHkdfSha3256"]),
        .library(name: "AbcHkdfSha3512", targets: ["AbcHkdfSha3512"]),
        .library(name: "AbcHkdfSm3", targets: ["AbcHkdfSm3"]),
        .library(name: "AbcAes128Cbc", targets: ["AbcAes128Cbc"]),
        .library(name: "AbcAes192Cbc", targets: ["AbcAes192Cbc"]),
        .library(name: "AbcAes256Cbc", targets: ["AbcAes256Cbc"]),
        .library(name: "AbcAes128Ctr", targets: ["AbcAes128Ctr"]),
        .library(name: "AbcAes192Ctr", targets: ["AbcAes192Ctr"]),
        .library(name: "AbcAes256Ctr", targets: ["AbcAes256Ctr"]),
        .library(name: "AbcAes128Cmac", targets: ["AbcAes128Cmac"]),
        .library(name: "AbcAes192Cmac", targets: ["AbcAes192Cmac"]),
        .library(name: "AbcAes256Cmac", targets: ["AbcAes256Cmac"]),
        .library(name: "AbcAes128Siv", targets: ["AbcAes128Siv"]),
        .library(name: "AbcAes192Siv", targets: ["AbcAes192Siv"]),
        .library(name: "AbcAes256Siv", targets: ["AbcAes256Siv"]),
        .library(name: "AbcAes128Kw", targets: ["AbcAes128Kw"]),
        .library(name: "AbcAes192Kw", targets: ["AbcAes192Kw"]),
        .library(name: "AbcAes256Kw", targets: ["AbcAes256Kw"]),
        .library(name: "AbcAes128Kwp", targets: ["AbcAes128Kwp"]),
        .library(name: "AbcAes192Kwp", targets: ["AbcAes192Kwp"]),
        .library(name: "AbcAes256Kwp", targets: ["AbcAes256Kwp"]),
        .library(name: "AbcAes128Xts", targets: ["AbcAes128Xts"]),
        .library(name: "AbcAes256Xts", targets: ["AbcAes256Xts"]),
        .library(name: "AbcSha224", targets: ["AbcSha224"]),
        .library(name: "AbcSha384", targets: ["AbcSha384"]),
        .library(name: "AbcSha512224", targets: ["AbcSha512224"]),
        .library(name: "AbcSha512256", targets: ["AbcSha512256"]),
        .library(name: "AbcSha3224", targets: ["AbcSha3224"]),
        .library(name: "AbcSha3384", targets: ["AbcSha3384"]),
        .library(name: "AbcSha3512", targets: ["AbcSha3512"]),
        .library(name: "AbcShake128", targets: ["AbcShake128"]),
        .library(name: "AbcBlake2s", targets: ["AbcBlake2s"]),
        .library(name: "AbcHmacSha384", targets: ["AbcHmacSha384"]),
        .library(name: "AbcHmacSha512", targets: ["AbcHmacSha512"]),
        .library(name: "AbcHmacSha3256", targets: ["AbcHmacSha3256"]),
        .library(name: "AbcHmacSha3512", targets: ["AbcHmacSha3512"]),
        .library(name: "AbcHkdfSha384", targets: ["AbcHkdfSha384"]),
        .library(name: "AbcHkdfSha512", targets: ["AbcHkdfSha512"]),
        .library(name: "AbcPbkdf2HmacSha384", targets: ["AbcPbkdf2HmacSha384"]),
        .library(name: "AbcPbkdf2HmacSha512", targets: ["AbcPbkdf2HmacSha512"]),
        .library(name: "AbcAes128", targets: ["AbcAes128"]),
        .library(name: "AbcAes192", targets: ["AbcAes192"]),
        .library(name: "AbcAes128Gcm", targets: ["AbcAes128Gcm"]),
        .library(name: "AbcAes192Gcm", targets: ["AbcAes192Gcm"]),
        .library(name: "AbcAes128Ccm", targets: ["AbcAes128Ccm"]),
        .library(name: "AbcAes192Ccm", targets: ["AbcAes192Ccm"]),
        .library(name: "AbcAes256Ccm", targets: ["AbcAes256Ccm"]),
        .library(name: "AbcXchacha20", targets: ["AbcXchacha20"]),
        .library(name: "AbcXchacha20Poly1305", targets: ["AbcXchacha20Poly1305"]),
        .library(name: "AbcCShake128", targets: ["AbcCShake128"]),
        .library(name: "AbcCShake256", targets: ["AbcCShake256"]),
        .library(name: "AbcKmac128", targets: ["AbcKmac128"]),
        .library(name: "AbcKmac256", targets: ["AbcKmac256"]),
        .library(name: "AbcKmacXof128", targets: ["AbcKmacXof128"]),
        .library(name: "AbcKmacXof256", targets: ["AbcKmacXof256"]),
        .library(name: "AbcTupleHash128", targets: ["AbcTupleHash128"]),
        .library(name: "AbcTupleHash256", targets: ["AbcTupleHash256"]),
        .library(name: "AbcTupleHashXof128", targets: ["AbcTupleHashXof128"]),
        .library(name: "AbcTupleHashXof256", targets: ["AbcTupleHashXof256"]),
        .library(name: "AbcParallelHash128", targets: ["AbcParallelHash128"]),
        .library(name: "AbcParallelHash256", targets: ["AbcParallelHash256"]),
        .library(name: "AbcParallelHashXof128", targets: ["AbcParallelHashXof128"]),
        .library(name: "AbcParallelHashXof256", targets: ["AbcParallelHashXof256"]),
        .library(name: "AbcTurboShake128", targets: ["AbcTurboShake128"]),
        .library(name: "AbcTurboShake256", targets: ["AbcTurboShake256"]),
        .library(name: "AbcKt128", targets: ["AbcKt128"]),
        .library(name: "AbcKt256", targets: ["AbcKt256"]),
        .library(name: "AbcAsconHash256", targets: ["AbcAsconHash256"]),
        .library(name: "AbcAsconXof128", targets: ["AbcAsconXof128"]),
        .library(name: "AbcKbkdfCtrHmacSha256", targets: ["AbcKbkdfCtrHmacSha256"]),
        .library(name: "AbcKbkdfCtrHmacSha384", targets: ["AbcKbkdfCtrHmacSha384"]),
        .library(name: "AbcKbkdfCtrHmacSha512", targets: ["AbcKbkdfCtrHmacSha512"]),
        .library(name: "AbcKbkdfCtrHmacSha3256", targets: ["AbcKbkdfCtrHmacSha3256"]),
        .library(name: "AbcOneStepSha256", targets: ["AbcOneStepSha256"]),
        .library(name: "AbcOneStepSha384", targets: ["AbcOneStepSha384"]),
        .library(name: "AbcOneStepSha512", targets: ["AbcOneStepSha512"]),
        .library(name: "AbcOneStepSha3256", targets: ["AbcOneStepSha3256"]),
        .library(name: "AbcOneStepHmacSha256", targets: ["AbcOneStepHmacSha256"]),
        .library(name: "AbcOneStepHmacSha384", targets: ["AbcOneStepHmacSha384"]),
        .library(name: "AbcOneStepHmacSha512", targets: ["AbcOneStepHmacSha512"]),
        .library(name: "AbcOneStepHmacSha3256", targets: ["AbcOneStepHmacSha3256"]),
        .library(name: "AbcX963KdfSha256", targets: ["AbcX963KdfSha256"]),
        .library(name: "AbcX963KdfSha384", targets: ["AbcX963KdfSha384"]),
        .library(name: "AbcX963KdfSha512", targets: ["AbcX963KdfSha512"]),
        .library(name: "AbcX963KdfSha3256", targets: ["AbcX963KdfSha3256"]),
        .library(name: "AbcTls13ExpandLabelSha256", targets: ["AbcTls13ExpandLabelSha256"]),
        .library(name: "AbcTls13ExpandLabelSha384", targets: ["AbcTls13ExpandLabelSha384"]),
        .library(name: "AbcKbkdfKmac128", targets: ["AbcKbkdfKmac128"]),
        .library(name: "AbcKbkdfKmac256", targets: ["AbcKbkdfKmac256"]),
    ],
    dependencies: [
        .package(path: "../internal/providers/aes-mode-extensions"),
        .package(path: "../internal/providers/signature-verification"),
        .package(path: "../internal/providers/interop"),
        .package(path: "../internal/providers/aes-modes"),
        .package(path: "../internal/providers/extended"),
        .package(path: "../internal/providers/aes-aead"),
        .package(path: "../internal/providers/xchacha"),
        .package(path: "../internal/providers/sponge"),
        .package(path: "../internal/providers/key-derivation"),
    ],
    targets: [
        .target(name: "AbcAes128Cfb8", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-cfb8/impl/swift"),
        .target(name: "AbcAes192Cfb8", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-cfb8/impl/swift"),
        .target(name: "AbcAes256Cfb8", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-cfb8/impl/swift"),
        .target(name: "AbcAes128Cfb128", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-cfb128/impl/swift"),
        .target(name: "AbcAes192Cfb128", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-cfb128/impl/swift"),
        .target(name: "AbcAes256Cfb128", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-cfb128/impl/swift"),
        .target(name: "AbcAes128Ofb", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-ofb/impl/swift"),
        .target(name: "AbcAes192Ofb", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-ofb/impl/swift"),
        .target(name: "AbcAes256Ofb", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-ofb/impl/swift"),
        .target(name: "AbcAes128CbcCs1", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-cbc-cs1/impl/swift"),
        .target(name: "AbcAes192CbcCs1", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-cbc-cs1/impl/swift"),
        .target(name: "AbcAes256CbcCs1", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-cbc-cs1/impl/swift"),
        .target(name: "AbcAes128CbcCs2", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-cbc-cs2/impl/swift"),
        .target(name: "AbcAes192CbcCs2", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-cbc-cs2/impl/swift"),
        .target(name: "AbcAes256CbcCs2", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-cbc-cs2/impl/swift"),
        .target(name: "AbcAes128CbcCs3", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes128-cbc-cs3/impl/swift"),
        .target(name: "AbcAes192CbcCs3", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes192-cbc-cs3/impl/swift"),
        .target(name: "AbcAes256CbcCs3", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "cipher/aes256-cbc-cs3/impl/swift"),
        .target(name: "AbcAes128Gmac", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "mac/aes128-gmac/impl/swift"),
        .target(name: "AbcAes192Gmac", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "mac/aes192-gmac/impl/swift"),
        .target(name: "AbcAes256Gmac", dependencies: [
            .product(name: "AbcAesModeExtensions", package: "aes-mode-extensions"),
        ], path: "mac/aes256-gmac/impl/swift"),
        .target(name: "AbcRsa2048Pkcs1Sha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pkcs1-sha256/impl/swift"),
        .target(name: "AbcRsa2048Pkcs1Sha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pkcs1-sha384/impl/swift"),
        .target(name: "AbcRsa2048Pkcs1Sha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pkcs1-sha512/impl/swift"),
        .target(name: "AbcRsa2048PssSha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pss-sha256/impl/swift"),
        .target(name: "AbcRsa2048PssSha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pss-sha384/impl/swift"),
        .target(name: "AbcRsa2048PssSha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa2048-pss-sha512/impl/swift"),
        .target(name: "AbcRsa3072Pkcs1Sha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pkcs1-sha256/impl/swift"),
        .target(name: "AbcRsa3072Pkcs1Sha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pkcs1-sha384/impl/swift"),
        .target(name: "AbcRsa3072Pkcs1Sha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pkcs1-sha512/impl/swift"),
        .target(name: "AbcRsa3072PssSha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pss-sha256/impl/swift"),
        .target(name: "AbcRsa3072PssSha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pss-sha384/impl/swift"),
        .target(name: "AbcRsa3072PssSha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa3072-pss-sha512/impl/swift"),
        .target(name: "AbcRsa4096Pkcs1Sha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa4096-pkcs1-sha256/impl/swift"),
        .target(name: "AbcRsa4096PssSha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/rsa4096-pss-sha512/impl/swift"),
        .target(name: "AbcEcdsaP384Sha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-p384-sha256/impl/swift"),
        .target(name: "AbcEcdsaP384Sha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-p384-sha384/impl/swift"),
        .target(name: "AbcEcdsaP384Sha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-p384-sha512/impl/swift"),
        .target(name: "AbcEcdsaP521Sha512", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-p521-sha512/impl/swift"),
        .target(name: "AbcEcdsaSecp256k1Sha256", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-secp256k1-sha256/impl/swift"),
        .target(name: "AbcEcdsaP256Sha384", dependencies: [
            .product(name: "AbcSignatureVerification", package: "signature-verification"),
        ], path: "signature/ecdsa-p256-sha384/impl/swift"),
        .target(name: "AbcSha1", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "hash/sha1/impl/swift"),
        .target(name: "AbcSm3", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "hash/sm3/impl/swift"),
        .target(name: "AbcRipemd160", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "hash/ripemd160/impl/swift"),
        .target(name: "AbcKeccak256", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "hash/keccak-256/impl/swift"),
        .target(name: "AbcHmacSha1", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha1/impl/swift"),
        .target(name: "AbcHmacSm3", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sm3/impl/swift"),
        .target(name: "AbcHmacRipemd160", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-ripemd160/impl/swift"),
        .target(name: "AbcHmacSha224", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha224/impl/swift"),
        .target(name: "AbcHmacSha512224", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha512-224/impl/swift"),
        .target(name: "AbcHmacSha512256", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha512-256/impl/swift"),
        .target(name: "AbcHmacSha3224", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha3-224/impl/swift"),
        .target(name: "AbcHmacSha3384", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "mac/hmac-sha3-384/impl/swift"),
        .target(name: "AbcHotpSha1", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "otp/hotp-sha1/impl/swift"),
        .target(name: "AbcTotpSha1", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "otp/totp-sha1/impl/swift"),
        .target(name: "AbcTotpSha256", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "otp/totp-sha256/impl/swift"),
        .target(name: "AbcTotpSha512", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "otp/totp-sha512/impl/swift"),
        .target(name: "AbcPbkdf2HmacSha1", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "kdf/pbkdf2-hmac-sha1/impl/swift"),
        .target(name: "AbcHkdfSha3256", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "kdf/hkdf-sha3-256/impl/swift"),
        .target(name: "AbcHkdfSha3512", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "kdf/hkdf-sha3-512/impl/swift"),
        .target(name: "AbcHkdfSm3", dependencies: [
            .product(name: "AbcInterop", package: "interop"),
        ], path: "kdf/hkdf-sm3/impl/swift"),
        .target(name: "AbcAes128Cbc", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes128-cbc/impl/swift"),
        .target(name: "AbcAes192Cbc", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes192-cbc/impl/swift"),
        .target(name: "AbcAes256Cbc", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes256-cbc/impl/swift"),
        .target(name: "AbcAes128Ctr", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes128-ctr/impl/swift"),
        .target(name: "AbcAes192Ctr", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes192-ctr/impl/swift"),
        .target(name: "AbcAes256Ctr", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes256-ctr/impl/swift"),
        .target(name: "AbcAes128Cmac", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "mac/aes128-cmac/impl/swift"),
        .target(name: "AbcAes192Cmac", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "mac/aes192-cmac/impl/swift"),
        .target(name: "AbcAes256Cmac", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "mac/aes256-cmac/impl/swift"),
        .target(name: "AbcAes128Siv", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "aead/aes128-siv/impl/swift"),
        .target(name: "AbcAes192Siv", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "aead/aes192-siv/impl/swift"),
        .target(name: "AbcAes256Siv", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "aead/aes256-siv/impl/swift"),
        .target(name: "AbcAes128Kw", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes128-kw/impl/swift"),
        .target(name: "AbcAes192Kw", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes192-kw/impl/swift"),
        .target(name: "AbcAes256Kw", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes256-kw/impl/swift"),
        .target(name: "AbcAes128Kwp", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes128-kwp/impl/swift"),
        .target(name: "AbcAes192Kwp", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes192-kwp/impl/swift"),
        .target(name: "AbcAes256Kwp", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes256-kwp/impl/swift"),
        .target(name: "AbcAes128Xts", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes128-xts/impl/swift"),
        .target(name: "AbcAes256Xts", dependencies: [
            .product(name: "AbcAesModes", package: "aes-modes"),
        ], path: "cipher/aes256-xts/impl/swift"),
        .target(name: "AbcKbkdfCtrHmacSha256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-ctr-hmac-sha256/impl/swift"),
        .target(name: "AbcKbkdfCtrHmacSha384", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-ctr-hmac-sha384/impl/swift"),
        .target(name: "AbcKbkdfCtrHmacSha512", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-ctr-hmac-sha512/impl/swift"),
        .target(name: "AbcKbkdfCtrHmacSha3256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-ctr-hmac-sha3-256/impl/swift"),
        .target(name: "AbcOneStepSha256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-sha256/impl/swift"),
        .target(name: "AbcOneStepSha384", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-sha384/impl/swift"),
        .target(name: "AbcOneStepSha512", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-sha512/impl/swift"),
        .target(name: "AbcOneStepSha3256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-sha3-256/impl/swift"),
        .target(name: "AbcOneStepHmacSha256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-hmac-sha256/impl/swift"),
        .target(name: "AbcOneStepHmacSha384", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-hmac-sha384/impl/swift"),
        .target(name: "AbcOneStepHmacSha512", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-hmac-sha512/impl/swift"),
        .target(name: "AbcOneStepHmacSha3256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/onestep-hmac-sha3-256/impl/swift"),
        .target(name: "AbcX963KdfSha256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/x963kdf-sha256/impl/swift"),
        .target(name: "AbcX963KdfSha384", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/x963kdf-sha384/impl/swift"),
        .target(name: "AbcX963KdfSha512", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/x963kdf-sha512/impl/swift"),
        .target(name: "AbcX963KdfSha3256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/x963kdf-sha3-256/impl/swift"),
        .target(name: "AbcTls13ExpandLabelSha256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/tls13-expand-label-sha256/impl/swift"),
        .target(name: "AbcTls13ExpandLabelSha384", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/tls13-expand-label-sha384/impl/swift"),
        .target(name: "AbcKbkdfKmac128", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-kmac128/impl/swift"),
        .target(name: "AbcKbkdfKmac256", dependencies: [
            .product(name: "AbcKeyDerivation", package: "key-derivation"),
        ], path: "kdf/kbkdf-kmac256/impl/swift"),
        .target(name: "AbcCShake128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/cshake128/impl/swift"),
        .target(name: "AbcCShake256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/cshake256/impl/swift"),
        .target(name: "AbcKmac128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "mac/kmac128/impl/swift"),
        .target(name: "AbcKmac256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "mac/kmac256/impl/swift"),
        .target(name: "AbcKmacXof128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "mac/kmacxof128/impl/swift"),
        .target(name: "AbcKmacXof256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "mac/kmacxof256/impl/swift"),
        .target(name: "AbcTupleHash128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/tuplehash128/impl/swift"),
        .target(name: "AbcTupleHash256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/tuplehash256/impl/swift"),
        .target(name: "AbcTupleHashXof128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/tuplehashxof128/impl/swift"),
        .target(name: "AbcTupleHashXof256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/tuplehashxof256/impl/swift"),
        .target(name: "AbcParallelHash128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/parallelhash128/impl/swift"),
        .target(name: "AbcParallelHash256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/parallelhash256/impl/swift"),
        .target(name: "AbcParallelHashXof128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/parallelhashxof128/impl/swift"),
        .target(name: "AbcParallelHashXof256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/parallelhashxof256/impl/swift"),
        .target(name: "AbcTurboShake128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/turboshake128/impl/swift"),
        .target(name: "AbcTurboShake256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/turboshake256/impl/swift"),
        .target(name: "AbcKt128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/kt128/impl/swift"),
        .target(name: "AbcKt256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/kt256/impl/swift"),
        .target(name: "AbcAsconHash256", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/ascon-hash256/impl/swift"),
        .target(name: "AbcAsconXof128", dependencies: [
            .product(name: "AbcSponge", package: "sponge"),
        ], path: "hash/ascon-xof128/impl/swift"),
        .target(name: "AbcSha224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha224/impl/swift"),
        .target(name: "AbcSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha384/impl/swift"),
        .target(name: "AbcSha512224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha512-224/impl/swift"),
        .target(name: "AbcSha512256", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha512-256/impl/swift"),
        .target(name: "AbcSha3224", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-224/impl/swift"),
        .target(name: "AbcSha3384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-384/impl/swift"),
        .target(name: "AbcSha3512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/sha3-512/impl/swift"),
        .target(name: "AbcShake128", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/shake128/impl/swift"),
        .target(name: "AbcBlake2s", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "hash/blake2s/impl/swift"),
        .target(name: "AbcHmacSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha384/impl/swift"),
        .target(name: "AbcHmacSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha512/impl/swift"),
        .target(name: "AbcHmacSha3256", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha3-256/impl/swift"),
        .target(name: "AbcHmacSha3512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "mac/hmac-sha3-512/impl/swift"),
        .target(name: "AbcHkdfSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/hkdf-sha384/impl/swift"),
        .target(name: "AbcHkdfSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/hkdf-sha512/impl/swift"),
        .target(name: "AbcPbkdf2HmacSha384", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/pbkdf2-hmac-sha384/impl/swift"),
        .target(name: "AbcPbkdf2HmacSha512", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "kdf/pbkdf2-hmac-sha512/impl/swift"),
        .target(name: "AbcAes128", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "cipher/aes128/impl/swift"),
        .target(name: "AbcAes192", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "cipher/aes192/impl/swift"),
        .target(name: "AbcAes128Gcm", dependencies: [
            .product(name: "AbcExtendedCrypto", package: "extended"),
        ], path: "aead/aes128-gcm/impl/swift"),
        .target(name: "AbcAes192Gcm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes192-gcm/impl/swift"),
        .target(name: "AbcAes128Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes128-ccm/impl/swift"),
        .target(name: "AbcAes192Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes192-ccm/impl/swift"),
        .target(name: "AbcAes256Ccm", dependencies: [
            .product(name: "AbcAesAead", package: "aes-aead"),
        ], path: "aead/aes256-ccm/impl/swift"),
        .target(name: "AbcXchacha20", dependencies: [
            .product(name: "AbcXChaChaSwift", package: "xchacha"),
        ], path: "cipher/xchacha20/impl/swift"),
        .target(name: "AbcXchacha20Poly1305", dependencies: [
            .product(name: "AbcXChaChaSwift", package: "xchacha"),
        ], path: "aead/xchacha20-poly1305/impl/swift"),
    ]
)
