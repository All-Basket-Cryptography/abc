import AbcInterop

public enum Sha1 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 1, key: [], input: input, context: [], factor: 0, size: 0)
    }
}
