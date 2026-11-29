import AbcAesModes

public enum Aes128Cmac {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModes.seal(profile: 7, key: key, context: [], input: input)
    }
}
