import AbcAesModes

public enum Aes256Kwp {
    public static func seal(key: [UInt8], context: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModes.seal(profile: 18, key: key, context: context, input: input)
    }

    public static func open(key: [UInt8], context: [UInt8], input: [UInt8]) throws -> [UInt8]? {
        try AesModes.open(profile: 18, key: key, context: context, input: input)
    }
}
