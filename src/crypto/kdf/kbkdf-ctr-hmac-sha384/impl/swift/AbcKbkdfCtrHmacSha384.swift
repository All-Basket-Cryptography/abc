import AbcKeyDerivation

public enum AbcKbkdfCtrHmacSha384 {
    public static func derive(key: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.counter(.sha384, key: key, info: info, length: length)
    }
}
