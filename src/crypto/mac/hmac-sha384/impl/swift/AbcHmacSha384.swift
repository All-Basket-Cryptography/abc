import AbcExtendedCrypto

public enum AbcHmacSha384 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.authenticate("hmac-sha384", key: key, input: input)
    }
}
