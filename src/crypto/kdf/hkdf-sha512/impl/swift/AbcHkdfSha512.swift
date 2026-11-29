import AbcExtendedCrypto

public enum AbcHkdfSha512 {
    public static func derive(ikm: [UInt8], salt: [UInt8], info: [UInt8], length: Int) throws -> [UInt8] {
        try ExtendedCrypto.hkdf("hkdf-sha512", ikm: ikm, salt: salt, info: info, length: length)
    }
}
