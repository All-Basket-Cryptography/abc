import AbcExtendedCrypto

public enum AbcSha3384 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha3-384", input: input)
    }
}
