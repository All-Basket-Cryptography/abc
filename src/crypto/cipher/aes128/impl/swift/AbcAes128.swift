import AbcExtendedCrypto

public enum AbcAes128 {
    public static func encrypt(key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.aesBlock("aes128", key: key, block: block)
    }

    public static func decrypt(key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.aesBlock("aes128", key: key, block: block, decrypt: true)
    }
}
