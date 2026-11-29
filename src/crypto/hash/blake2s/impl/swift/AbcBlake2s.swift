import AbcExtendedCrypto

public enum AbcBlake2s {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("blake2s", input: input)
    }
}
