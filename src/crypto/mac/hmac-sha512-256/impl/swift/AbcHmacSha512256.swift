import AbcInterop

public enum HmacSha512256 {
    public static func authenticate(key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 10, key: key, input: input, context: [], factor: 0, size: 0)
    }
}
