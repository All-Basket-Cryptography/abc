import AbcKeyDerivation

public enum AbcOneStepSha3256 {
    public static func derive(secret: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.oneStep(.sha3_256, secret: secret, info: info, length: length)
    }
}
