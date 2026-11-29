import AbcSponge

public enum AbcTupleHashXof256 {
    public static func digest(items: [[UInt8]], custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.tuplehash(.bits256, xof: true, items: items, custom: custom, length: length)
    }
}
