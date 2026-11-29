import AbcAesAead

public enum AbcAes128Ccm {
    public static func seal(key: [UInt8], nonce: [UInt8],
                            aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        try AesAead.aes128Ccm.seal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
    }

    public static func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], packet: [UInt8]) throws -> [UInt8]? {
        try AesAead.aes128Ccm.open(key: key, nonce: nonce, aad: aad, packet: packet)
    }
}
