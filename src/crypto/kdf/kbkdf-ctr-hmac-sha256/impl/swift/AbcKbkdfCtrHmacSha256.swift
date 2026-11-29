import AbcKeyDerivation

public enum AbcKbkdfCtrHmacSha256 {
    public static func derive(key: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.counter(.sha256, key: key, info: info, length: length)
    }
}
