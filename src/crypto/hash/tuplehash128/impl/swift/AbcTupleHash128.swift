import AbcSponge

public enum AbcTupleHash128 {
    public static func digest(items: [[UInt8]], custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.tuplehash(.bits128, xof: false, items: items, custom: custom, length: length)
    }
}
