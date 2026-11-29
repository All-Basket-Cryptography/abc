import AbcKeyDerivation

public enum AbcX963KdfSha3256 {
    public static func derive(secret: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.x963(.sha3_256, secret: secret, info: info, length: length)
    }
}
