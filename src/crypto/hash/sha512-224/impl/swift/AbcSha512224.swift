import AbcExtendedCrypto

public enum AbcSha512224 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try ExtendedCrypto.digest("sha512-224", input: input)
    }
}
