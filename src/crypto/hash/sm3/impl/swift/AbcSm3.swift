import AbcInterop

public enum Sm3 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 2, key: [], input: input, context: [], factor: 0, size: 0)
    }
}
