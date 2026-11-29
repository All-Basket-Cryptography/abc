import AbcInterop

public enum TotpSha1 {
    public static func generate(key: [UInt8], unixSeconds: UInt64, digits: Int) throws -> [UInt8] {
        try Interop.run(profile: 14, key: key, input: [], context: [], factor: unixSeconds, size: digits)
    }
}
