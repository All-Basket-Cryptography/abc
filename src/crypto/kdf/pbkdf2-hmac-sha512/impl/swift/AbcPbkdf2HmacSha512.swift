import AbcExtendedCrypto

public enum AbcPbkdf2HmacSha512 {
    public static func derive(password: [UInt8], salt: [UInt8],
                              iterations: Int, length: Int) throws -> [UInt8] {
        try ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", password: password, salt: salt,
                                  iterations: iterations, length: length)
    }
}
