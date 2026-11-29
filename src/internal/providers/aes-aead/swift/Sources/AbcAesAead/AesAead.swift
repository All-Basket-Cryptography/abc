import CAbcAesAeadOpenSSL

public enum AesAeadError: Error {
    case invalidLength
    case providerFailure
}

public enum AesAead: String, CaseIterable, Sendable {
    case aes192Gcm = "aes192-gcm"
    case aes128Ccm = "aes128-ccm"
    case aes192Ccm = "aes192-ccm"
    case aes256Ccm = "aes256-ccm"

    private static let tagBytes = 16
    private var isCcm: Bool { self != .aes192Gcm }

    public static var providerVersion: String { String(cString: OpenSSL_version(0)) }

    private var cipher: OpaquePointer? {
        switch self {
        case .aes192Gcm: return EVP_aes_192_gcm()
        case .aes128Ccm: return EVP_aes_128_ccm()
        case .aes192Ccm: return EVP_aes_192_ccm()
        case .aes256Ccm: return EVP_aes_256_ccm()
        }
    }

    private var keyBytes: Int {
        switch self {
        case .aes128Ccm: return 16
        case .aes192Ccm, .aes192Gcm: return 24
        case .aes256Ccm: return 32
        }
    }

    private func validate(key: [UInt8], nonce: [UInt8], aad: [UInt8], payloadBytes: Int) throws {
        let maximum = isCcm ? 0xFFFFFF : Int(Int32.max) - Self.tagBytes
        guard key.count == keyBytes, nonce.count == 12, aad.count <= Int(Int32.max),
              payloadBytes <= maximum else { throw AesAeadError.invalidLength }
    }

    public func seal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        try validate(key: key, nonce: nonce, aad: aad, payloadBytes: plaintext.count)
        guard let packet = try apply(key: key, nonce: nonce, aad: aad, input: plaintext, tag: nil) else {
            throw AesAeadError.providerFailure
        }
        return packet
    }

    public func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], packet: [UInt8]) throws -> [UInt8]? {
        try validate(key: key, nonce: nonce, aad: aad, payloadBytes: max(0, packet.count - Self.tagBytes))
        guard packet.count >= Self.tagBytes else { return nil }
        return try apply(key: key, nonce: nonce, aad: aad, input: Array(packet.dropLast(Self.tagBytes)),
                         tag: Array(packet.suffix(Self.tagBytes)))
    }

    private func apply(key: [UInt8], nonce: [UInt8], aad: [UInt8], input: [UInt8], tag: [UInt8]?) throws -> [UInt8]? {
        guard let cipher, let context = EVP_CIPHER_CTX_new() else { throw AesAeadError.providerFailure }
        defer { EVP_CIPHER_CTX_free(context) }
        let sealing = tag == nil
        let direction: Int32 = sealing ? 1 : 0
        let tagBytes = Int32(Self.tagBytes)
        guard EVP_CipherInit_ex(context, cipher, nil, nil, nil, direction) == 1,
              EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_IVLEN, Int32(nonce.count), nil) == 1 else {
            throw AesAeadError.providerFailure
        }
        if var tag {
            guard tag.withUnsafeMutableBytes({
                EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, tagBytes, $0.baseAddress)
            }) == 1 else { throw AesAeadError.providerFailure }
        } else if isCcm {
            guard EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, tagBytes, nil) == 1 else {
                throw AesAeadError.providerFailure
            }
        }
        let started = key.withUnsafeBufferPointer { keyBuffer in
            nonce.withUnsafeBufferPointer { iv in
                EVP_CipherInit_ex(context, nil, nil, keyBuffer.baseAddress, iv.baseAddress, direction)
            }
        }
        guard started == 1 else { throw AesAeadError.providerFailure }

        var discarded: Int32 = 0
        if isCcm {
            guard EVP_CipherUpdate(context, nil, &discarded, nil, Int32(input.count)) == 1 else {
                throw AesAeadError.providerFailure
            }
        }
        if !aad.isEmpty {
            guard aad.withUnsafeBufferPointer({
                EVP_CipherUpdate(context, nil, &discarded, $0.baseAddress, Int32($0.count))
            }) == 1 else { throw AesAeadError.providerFailure }
        }

        // CCM performs authentication during the data update. A zero-byte
        // message still needs a non-null input pointer to reach that path.
        let readable = input.isEmpty ? [0] : input
        var output = [UInt8](repeating: 0, count: input.count + Self.tagBytes)
        defer {
            if !sealing {
                output.withUnsafeMutableBytes {
                    if let address = $0.baseAddress { OPENSSL_cleanse(address, $0.count) }
                }
            }
        }
        var moved: Int32 = 0
        let updated = readable.withUnsafeBufferPointer { source in
            output.withUnsafeMutableBufferPointer { destination in
                EVP_CipherUpdate(context, destination.baseAddress, &moved, source.baseAddress, Int32(input.count))
            }
        }
        if updated != 1 && isCcm && !sealing { return nil }
        guard updated == 1, Int(moved) == input.count else { throw AesAeadError.providerFailure }
        var tail: Int32 = 0
        let finalized = output.withUnsafeMutableBufferPointer {
            EVP_CipherFinal_ex(context, $0.baseAddress?.advanced(by: input.count), &tail)
        }
        if finalized != 1 && !isCcm && !sealing { return nil }
        guard finalized == 1, tail == 0 else { throw AesAeadError.providerFailure }
        if sealing {
            guard output.withUnsafeMutableBytes({
                EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, tagBytes,
                                    $0.baseAddress?.advanced(by: input.count))
            }) == 1 else { throw AesAeadError.providerFailure }
            return output
        }
        return Array(output.prefix(input.count))
    }
}
