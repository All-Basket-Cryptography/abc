import AbcExtendedCrypto

public enum AbcShake128 {
    public static func digest(input: [UInt8], length: Int) throws -> [UInt8] {
        try ExtendedCrypto.digest("shake128", input: input, length: length)
    }
}
