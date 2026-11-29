import AbcInterop

public enum HmacSha512224 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 9, key: key, input: input, context: [], factor: 0, size: 0)
    }
}
