import AbcExtendedCrypto

public enum AbcHmacSha3512 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.authenticate("hmac-sha3-512", key: key, input: input)
    }
}
