import AbcAesModes

public enum Aes256Cmac {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModes.seal(profile: 9, key: key, context: [], input: input)
    }
}
