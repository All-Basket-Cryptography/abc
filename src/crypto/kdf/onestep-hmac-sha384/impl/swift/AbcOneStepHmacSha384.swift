import AbcKeyDerivation

public enum AbcOneStepHmacSha384 {
    public static func derive(secret: [UInt8], info: [UInt8],
                              salt: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.oneStepHmac(.sha384, secret: secret, info: info, salt: salt, length: length)
    }
}
