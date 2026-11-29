import AbcInterop

public enum HotpSha1 {
    public static func generate(key: [UInt8], counter: UInt64, digits: Int) throws -> [UInt8] {
        try Interop.run(profile: 13, key: key, input: [], context: [], factor: counter, size: digits)
    }
}
