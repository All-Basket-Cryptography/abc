import AbcAesAead

public enum AbcAes192Ccm {
    public static func seal(key: [UInt8], nonce: [UInt8],
                            aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        try AesAead.aes192Ccm.seal(key: key, nonce: nonce, aad: aad, plaintext: plaintext)
    }

    public static func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], packet: [UInt8]) throws -> [UInt8]? {
        try AesAead.aes192Ccm.open(key: key, nonce: nonce, aad: aad, packet: packet)
    }
}
