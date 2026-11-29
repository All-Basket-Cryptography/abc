import AbcKeyDerivation

public enum AbcX963KdfSha512 {
    public static func derive(secret: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.x963(.sha512, secret: secret, info: info, length: length)
    }
}
