import AbcExtendedCrypto

public enum AbcHmacSha3256 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.authenticate("hmac-sha3-256", key: key, input: input)
    }
}
