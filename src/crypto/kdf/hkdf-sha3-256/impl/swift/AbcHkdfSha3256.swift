import AbcInterop

public enum HkdfSha3256 {
    public static func derive(ikm: [UInt8], salt: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try Interop.run(profile: 18, key: ikm, input: salt, context: info, factor: 0, size: length)
    }
}
