import AbcSponge

public enum AbcKt128 {
    public static func digest(message: [UInt8], custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.kangarootwelve(.bits128, message: message, custom: custom, length: length)
    }
}
