import AbcInterop

public enum Pbkdf2HmacSha1 {
    public static func derive(password: [UInt8], salt: [UInt8], iterations: UInt32, length: Int) throws -> [UInt8] {
        try Interop.run(profile: 17, key: password, input: salt, context: [], factor: UInt64(iterations), size: length)
    }
}
