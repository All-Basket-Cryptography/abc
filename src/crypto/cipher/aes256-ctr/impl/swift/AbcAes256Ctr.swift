import AbcAesModes

public enum Aes256Ctr {
    public static func seal(key: [UInt8], context: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModes.seal(profile: 6, key: key, context: context, input: input)
    }

    public static func open(key: [UInt8], context: [UInt8], input: [UInt8]) throws -> [UInt8]? {
        try AesModes.open(profile: 6, key: key, context: context, input: input)
    }
}
