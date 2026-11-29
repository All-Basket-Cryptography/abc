import AbcKeyDerivation

public enum AbcOneStepSha512 {
    public static func derive(secret: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try AbcKeyDerivation.oneStep(.sha512, secret: secret, info: info, length: length)
    }
}
