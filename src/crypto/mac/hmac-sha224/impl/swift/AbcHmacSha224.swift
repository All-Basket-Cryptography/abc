import AbcInterop

public enum HmacSha224 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 8, key: key, input: input, context: [], factor: 0, size: 0)
    }
}
