import AbcExtendedCrypto

public enum AbcSha224 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha224", input: input)
    }
}
