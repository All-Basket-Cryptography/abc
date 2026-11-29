import AbcKeyDerivation

public enum AbcX963KdfSha256 {
    public static func derive(secret: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.x963(.sha256, secret: secret, info: info, length: length)
    }
}
