import AbcExtendedCrypto

public enum AbcAes128Gcm {
    public static func seal(key: [UInt8], nonce: [UInt8],
                            aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.seal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
    }

    public static func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], packet: [UInt8]) throws -> [UInt8]? {
        try ExtendedCrypto.open(key: key, nonce: nonce, aad: aad, packet: packet)
    }
}
