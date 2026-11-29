import AbcKeyDerivation

public enum AbcOneStepHmacSha512 {
    public static func derive(secret: [UInt8], info: [UInt8],
                              salt: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.oneStepHmac(.sha512, secret: secret, info: info, salt: salt, length: length)
    }
}
