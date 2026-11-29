import AbcSponge

public enum AbcAsconXof128 {
    public static func digest(message: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.asconXof128(message, length: length)
    }
}
