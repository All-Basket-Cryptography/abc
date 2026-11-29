import AbcInterop

public enum HkdfSm3 {
    public static func derive(ikm: [UInt8], salt: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try Interop.run(profile: 20, key: ikm, input: salt, context: info, factor: 0, size: length)
    }
}
