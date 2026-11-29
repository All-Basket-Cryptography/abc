import CAbcExtendedOpenSSL

extension ExtendedCrypto {
    public static func aesBlock(_ profile: String, key: [UInt8], block: [UInt8],
                                decrypt: Bool = false) throws -> [UInt8] {
        let width: Int
        let algorithm: OpaquePointer?
        switch profile {
        case "aes128":
            width = 16
            algorithm = EVP_aes_128_ecb()
        case "aes192":
            width = 24
            algorithm = EVP_aes_192_ecb()
        default:
            throw CryptoError.unsupportedProfile
        }
        guard key.count == width, block.count == 16 else { throw CryptoError.invalidLength }
        guard let result = try cipher(algorithm, key: key, nonce: [], aad: [], input: block,
                                      tag: nil, encrypt: !decrypt, authenticated: false) else {
            throw CryptoError.providerFailure
        }
        return result
    }

    public static func seal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        guard key.count == 16, nonce.count == 12 else { throw CryptoError.invalidLength }
        guard let result = try cipher(EVP_aes_128_gcm(), key: key, nonce: nonce, aad: aad, input: plaintext,
                                      tag: nil, encrypt: true, authenticated: true) else {
            throw CryptoError.providerFailure
        }
        return result
    }

    public static func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], packet: [UInt8]) throws -> [UInt8]? {
        guard key.count == 16, nonce.count == 12 else { throw CryptoError.invalidLength }
        guard packet.count >= tagBytes else { return nil }
        return try cipher(EVP_aes_128_gcm(), key: key, nonce: nonce, aad: aad,
                          input: Array(packet.dropLast(tagBytes)), tag: Array(packet.suffix(tagBytes)),
                          encrypt: false, authenticated: true)
    }

    private static func cipher(_ algorithm: OpaquePointer?, key: [UInt8], nonce: [UInt8], aad: [UInt8],
                               input: [UInt8], tag: [UInt8]?, encrypt: Bool, authenticated: Bool) throws -> [UInt8]? {
        guard input.count <= maximumCount - tagBytes, aad.count <= maximumCount else {
            throw CryptoError.invalidLength
        }
        guard let algorithm, let context = EVP_CIPHER_CTX_new() else { throw CryptoError.providerFailure }
        defer { EVP_CIPHER_CTX_free(context) }
        let started = key.withUnsafeBufferPointer { keyBytes in
            nonce.withUnsafeBufferPointer { iv in
                EVP_CipherInit_ex(context, algorithm, nil, keyBytes.baseAddress,
                                  nonce.isEmpty ? nil : iv.baseAddress, encrypt ? 1 : 0)
            }
        }
        guard started == 1 else { throw CryptoError.providerFailure }
        if authenticated {
            var absorbed: Int32 = 0
            guard aad.isEmpty || aad.withUnsafeBufferPointer({
                EVP_CipherUpdate(context, nil, &absorbed, $0.baseAddress, Int32($0.count))
            }) == 1 else { throw CryptoError.providerFailure }
        } else {
            guard EVP_CIPHER_CTX_set_padding(context, 0) == 1 else { throw CryptoError.providerFailure }
        }

        var output = [UInt8](repeating: 0, count: input.count + tagBytes)
        defer { if !encrypt { clear(&output) } }
        var moved: Int32 = 0
        if !input.isEmpty {
            let updated = input.withUnsafeBufferPointer { source in
                output.withUnsafeMutableBufferPointer { result in
                    EVP_CipherUpdate(context, result.baseAddress, &moved, source.baseAddress, Int32(source.count))
                }
            }
            guard updated == 1, (0...input.count).contains(Int(moved)) else { throw CryptoError.providerFailure }
        }

        if var tag {
            guard tag.withUnsafeMutableBytes({
                EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_SET_TAG, Int32(tagBytes), $0.baseAddress)
            }) == 1 else { throw CryptoError.providerFailure }
        }
        var finalBytes: Int32 = 0
        let finalized = output.withUnsafeMutableBufferPointer {
            EVP_CipherFinal_ex(context, $0.baseAddress?.advanced(by: Int(moved)), &finalBytes)
        }
        if finalized != 1 {
            if authenticated && !encrypt { return nil }
            throw CryptoError.providerFailure
        }
        let written = Int(moved) + Int(finalBytes)
        guard written == input.count else { throw CryptoError.providerFailure }
        if authenticated && encrypt {
            guard output.withUnsafeMutableBytes({
                EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_GCM_GET_TAG, Int32(tagBytes),
                                    $0.baseAddress?.advanced(by: written))
            }) == 1 else { throw CryptoError.providerFailure }
            return output
        }
        return Array(output.prefix(written))
    }
}
