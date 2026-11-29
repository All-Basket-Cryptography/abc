import AbcAesModeExtensions

public enum Aes128Gmac {
    public static func authenticate(key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        try AesModeExtensions.authenticate(profile: 19, key: key, nonce: nonce, aad: aad)
    }

    public static func verify(key: [UInt8], nonce: [UInt8], aad: [UInt8], tag: [UInt8]) throws -> Bool {
        try AesModeExtensions.verify(profile: 19, key: key, nonce: nonce, aad: aad, tag: tag)
    }
}
