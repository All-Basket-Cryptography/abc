import AbcExtendedCrypto

public enum AbcSha3224 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha3-224", input: input)
    }
}
