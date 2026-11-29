import AbcExtendedCrypto

public enum AbcHmacSha512 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.authenticate("hmac-sha512", key: key, input: input)
    }
}
