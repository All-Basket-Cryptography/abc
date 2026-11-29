import AbcExtendedCrypto

public enum AbcSha512256 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha512-256", input: input)
    }
}
