import AbcAesModeExtensions

public enum Aes128CbcCs3 {
    public static func seal(key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModeExtensions.seal(profile: 16, key: key, iv: iv, input: input)
    }

    public static func open(key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModeExtensions.open(profile: 16, key: key, iv: iv, input: input)
    }
}
