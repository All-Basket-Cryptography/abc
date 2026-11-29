import AbcExtendedCrypto

public enum AbcPbkdf2HmacSha384 {
    public static func derive(password: [UInt8], salt: [UInt8],
                              iterations: Int, length: Int) throws -> [UInt8] {
        try ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha384", password: password, salt: salt,
                                  iterations: iterations, length: length)
    }
}
