import AbcInterop

public enum Keccak256 {
    public static func digest(input: [UInt8]) throws -> [UInt8] {
        try Interop.run(profile: 4, key: [], input: input, context: [], factor: 0, size: 0)
    }
}
