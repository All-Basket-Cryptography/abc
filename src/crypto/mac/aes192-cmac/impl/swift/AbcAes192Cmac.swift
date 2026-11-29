import AbcAesModes

public enum Aes192Cmac {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModes.seal(profile: 8, key: key, context: [], input: input)
    }
}
