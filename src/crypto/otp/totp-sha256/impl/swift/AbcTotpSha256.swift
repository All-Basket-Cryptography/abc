import AbcInterop

public enum TotpSha256 {
    public static func generate(key: [UInt8], unixSeconds: UInt64, digits: Int) throws -> [UInt8] {
        try Interop.run(profile: 15, key: key, input: [], context: [], factor: unixSeconds, size: digits)
    }
}
