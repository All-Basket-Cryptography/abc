import AbcSponge

public enum AbcKmacXof128 {
    public static func authenticate(key: [UInt8], message: [UInt8],
                                    custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.kmac(.bits128, xof: true, key: key, message: message, custom: custom, length: length)
    }
}
