import AbcInterop

public enum Ripemd160 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 3, key: [], input: input, context: [], factor: 0, size: 0)
    }
}
