import AbcExtendedCrypto

public enum AbcSha384 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha384", input: input)
    }
}
