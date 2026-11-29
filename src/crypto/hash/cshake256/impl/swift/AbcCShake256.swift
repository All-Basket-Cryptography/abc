import AbcSponge

public enum AbcCShake256 {
    public static func digest(message: [UInt8], name: [UInt8],
                              custom: [UInt8], length: Int) throws -> [UInt8] {
        try AbcSponge.cshake(.bits256, message: message, name: name, custom: custom, length: length)
    }
}
