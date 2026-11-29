import AbcKeyDerivation

public enum AbcKbkdfCtrHmacSha3256 {
    public static func derive(key: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.counter(.sha3_256, key: key, info: info, length: length)
    }
}
