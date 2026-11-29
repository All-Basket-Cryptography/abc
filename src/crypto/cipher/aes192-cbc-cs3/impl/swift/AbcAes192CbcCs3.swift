import AbcAesModeExtensions

public enum Aes192CbcCs3 {
    public static func seal(key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModeExtensions.seal(profile: 17, key: key, iv: iv, input: input)
    }

    public static func open(key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try AesModeExtensions.open(profile: 17, key: key, iv: iv, input: input)
    }
}
