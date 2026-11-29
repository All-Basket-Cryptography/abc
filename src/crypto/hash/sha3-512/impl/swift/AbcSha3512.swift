import AbcExtendedCrypto

public enum AbcSha3512 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha3-512", input: input)
    }
}
