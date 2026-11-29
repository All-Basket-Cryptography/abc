import AbcSponge

public enum AbcTupleHash256 {
    public static func digest(items: [[UInt8]], custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.tuplehash(.bits256, xof: false, items: items, custom: custom, length: length)
    }
}
