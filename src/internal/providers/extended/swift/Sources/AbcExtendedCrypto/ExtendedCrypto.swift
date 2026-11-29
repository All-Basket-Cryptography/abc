import CAbcExtendedOpenSSL

public enum CryptoError: Error {
    case unsupportedProfile
    case invalidLength
    case providerFailure
}

public enum ExtendedCrypto {
    static let maximumCount = Int(Int32.max)
    static let tagBytes = 16
    private static let maximumDerivedBytes = Int(Int32.max) / 8

    private static let digests = [
        "sha224": ("SHA224", 28), "sha384": ("SHA384", 48),
        "sha512-224": ("SHA512-224", 28), "sha512-256": ("SHA512-256", 32),
        "sha3-224": ("SHA3-224", 28), "sha3-384": ("SHA3-384", 48),
        "sha3-512": ("SHA3-512", 64), "blake2s": ("BLAKE2S-256", 32),
    ]
    private static let macs = [
        "hmac-sha384": ("SHA384", 48), "hmac-sha512": ("SHA512", 64),
        "hmac-sha3-256": ("SHA3-256", 32), "hmac-sha3-512": ("SHA3-512", 64),
    ]
    private static let extractExpand = ["hkdf-sha384": ("SHA384", 48), "hkdf-sha512": ("SHA512", 64)]
    private static let passwordDigests = ["pbkdf2-hmac-sha384": "SHA384", "pbkdf2-hmac-sha512": "SHA512"]

    public static var providerVersion: String {
        String(cString: OpenSSL_version(0))
    }

    public static func digest(_ profile: String, input: [UInt8], length: Int? = nil) throws -> [UInt8] {
        if profile == "shake128" {
            guard let length, (0...maximumDerivedBytes).contains(length) else { throw CryptoError.invalidLength }
            return try hash("SHAKE128", input: input, width: length, extendable: true)
        }
        guard let (name, width) = digests[profile] else { throw CryptoError.unsupportedProfile }
        guard length == nil else { throw CryptoError.invalidLength }
        return try hash(name, input: input, width: width, extendable: false)
    }

    private static func hash(_ name: String, input: [UInt8], width: Int, extendable: Bool) throws -> [UInt8] {
        guard let algorithm = name.withCString({ EVP_MD_fetch(nil, $0, nil) }) else {
            throw CryptoError.providerFailure
        }
        defer { EVP_MD_free(algorithm) }
        guard let context = EVP_MD_CTX_new() else { throw CryptoError.providerFailure }
        defer { EVP_MD_CTX_free(context) }
        guard EVP_DigestInit_ex(context, algorithm, nil) == 1,
              input.withUnsafeBytes({ EVP_DigestUpdate(context, $0.baseAddress, $0.count) }) == 1 else {
            throw CryptoError.providerFailure
        }
        var output = [UInt8](repeating: 0, count: max(width, 1))
        if extendable {
            guard output.withUnsafeMutableBufferPointer({ EVP_DigestFinalXOF(context, $0.baseAddress, width) }) == 1 else {
                throw CryptoError.providerFailure
            }
        } else {
            var written: UInt32 = 0
            guard output.withUnsafeMutableBufferPointer({ EVP_DigestFinal_ex(context, $0.baseAddress, &written) }) == 1,
                  Int(written) == width else { throw CryptoError.providerFailure }
        }
        return width == 0 ? [] : output
    }

    public static func authenticate(_ profile: String, key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        guard let (name, width) = macs[profile] else { throw CryptoError.unsupportedProfile }
        return try mac(name, width: width, key: key, input: input)
    }

    private static func mac(_ name: String, width: Int, key: [UInt8], input: [UInt8]) throws -> [UInt8] {
        guard key.count <= maximumCount else { throw CryptoError.invalidLength }
        guard let algorithm = name.withCString({ EVP_MD_fetch(nil, $0, nil) }) else {
            throw CryptoError.providerFailure
        }
        defer { EVP_MD_free(algorithm) }
        var output = [UInt8](repeating: 0, count: width)
        var written: UInt32 = 0
        // A non-null pointer with explicit length zero represents an empty key.
        let keyStorage = key.isEmpty ? [0] : key
        let succeeded = keyStorage.withUnsafeBytes { keyBytes in
            input.withUnsafeBufferPointer { message in
                output.withUnsafeMutableBufferPointer { result in
                    HMAC(algorithm, keyBytes.baseAddress, Int32(key.count), message.baseAddress,
                         message.count, result.baseAddress, &written) != nil
                }
            }
        }
        guard succeeded, Int(written) == width else { throw CryptoError.providerFailure }
        return output
    }

    static func clear(_ value: inout [UInt8]) {
        value.withUnsafeMutableBytes { bytes in
            if let base = bytes.baseAddress { OPENSSL_cleanse(base, bytes.count) }
        }
    }

    public static func hkdf(_ profile: String, ikm: [UInt8], salt: [UInt8], info: [UInt8],
                            length: Int) throws -> [UInt8] {
        guard let (name, width) = extractExpand[profile] else { throw CryptoError.unsupportedProfile }
        guard (0...255 * width).contains(length), info.count <= maximumCount - width - 1 else {
            throw CryptoError.invalidLength
        }
        let extractSalt = salt.isEmpty ? [UInt8](repeating: 0, count: width) : salt
        var prk = try mac(name, width: width, key: extractSalt, input: ikm)
        var previous: [UInt8] = []
        defer { clear(&prk); clear(&previous) }
        var output: [UInt8] = []
        output.reserveCapacity(length)
        for offset in stride(from: 0, to: length, by: width) {
            var message = previous
            message.append(contentsOf: info)
            message.append(UInt8(offset / width + 1))
            defer { clear(&message) }
            let block = try mac(name, width: width, key: prk, input: message)
            clear(&previous)
            previous = block
            output.append(contentsOf: block.prefix(length - offset))
        }
        return output
    }

    public static func pbkdf2(_ profile: String, password: [UInt8], salt: [UInt8], iterations: Int,
                              length: Int) throws -> [UInt8] {
        guard let name = passwordDigests[profile] else { throw CryptoError.unsupportedProfile }
        guard (1...maximumDerivedBytes).contains(length), (1...maximumCount).contains(iterations),
              password.count <= maximumCount, salt.count <= maximumCount else { throw CryptoError.invalidLength }
        guard let algorithm = name.withCString({ EVP_MD_fetch(nil, $0, nil) }) else {
            throw CryptoError.providerFailure
        }
        defer { EVP_MD_free(algorithm) }
        var output = [UInt8](repeating: 0, count: length)
        let result = password.withUnsafeBytes { pass in
            salt.withUnsafeBufferPointer { saltBytes in
                output.withUnsafeMutableBufferPointer { destination in
                    PKCS5_PBKDF2_HMAC(pass.bindMemory(to: CChar.self).baseAddress, Int32(pass.count),
                                     saltBytes.baseAddress, Int32(saltBytes.count), Int32(iterations),
                                     algorithm, Int32(length), destination.baseAddress)
                }
            }
        }
        guard result == 1 else { throw CryptoError.providerFailure }
        return output
    }
}
