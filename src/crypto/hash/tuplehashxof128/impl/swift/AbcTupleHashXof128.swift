import AbcSponge

public enum AbcTupleHashXof128 {
    public static func digest(items: [[UInt8]], custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.tuplehash(.bits128, xof: true, items: items, custom: custom, length: length)
    }
}
