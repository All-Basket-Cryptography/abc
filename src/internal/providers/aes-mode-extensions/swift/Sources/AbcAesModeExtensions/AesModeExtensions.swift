import CAbcAesModeExtensions

public enum AesModeExtensionsError: Error {
    case invalidParameters
    case providerFailure
}

public enum AesModeExtensions {
    private typealias OutputOperation = (
        Int32, abc_aes_mode_extensions_input, abc_aes_mode_extensions_input,
        abc_aes_mode_extensions_input, abc_aes_mode_extensions_output, UnsafeMutablePointer<Int>?
    ) -> abc_aes_mode_extensions_status

    public static var providerVersion: String {
        String(cString: abc_aes_mode_extensions_provider())
    }

    public static func seal(profile: Int32, key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try apply(abc_aes_mode_extensions_seal, profile: profile, key: key, iv: iv, input: input)
    }

    public static func open(profile: Int32, key: [UInt8], iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        try apply(abc_aes_mode_extensions_open, profile: profile, key: key, iv: iv, input: input)
    }

    public static func authenticate(profile: Int32, key: [UInt8], nonce: [UInt8],
                                    aad: [UInt8]) throws -> [UInt8] {
        try apply(abc_aes_mode_extensions_authenticate, profile: profile, key: key, iv: nonce, input: aad)
    }

    public static func verify(profile: Int32, key: [UInt8], nonce: [UInt8],
                              aad: [UInt8], tag: [UInt8]) throws -> Bool {
        let status = withView(key) { key in
            withView(nonce) { nonce in
                withView(aad) { aad in
                    withView(tag) { tag in
                        abc_aes_mode_extensions_verify(profile, key, nonce, aad, tag)
                    }
                }
            }
        }
        if status == ABC_AES_MODE_EXTENSIONS_AUTH_FAILED { return false }
        try check(status)
        return true
    }

    private static func check(_ status: abc_aes_mode_extensions_status) throws {
        if status == ABC_AES_MODE_EXTENSIONS_INVALID { throw AesModeExtensionsError.invalidParameters }
        if status != ABC_AES_MODE_EXTENSIONS_OK { throw AesModeExtensionsError.providerFailure }
    }

    private static func withView<T>(_ bytes: [UInt8], _ action: (abc_aes_mode_extensions_input) -> T) -> T {
        bytes.withUnsafeBufferPointer {
            action(abc_aes_mode_extensions_input(data: $0.baseAddress, len: $0.count))
        }
    }

    private static func apply(_ operation: OutputOperation, profile: Int32, key: [UInt8],
                              iv: [UInt8], input: [UInt8]) throws -> [UInt8] {
        var capacity = 0
        try check(abc_aes_mode_extensions_capacity(profile, input.count, &capacity))
        var result = [UInt8](repeating: 0, count: capacity)
        var written = 0
        let status = withView(key) { key in
            withView(iv) { iv in
                withView(input) { input in
                    result.withUnsafeMutableBufferPointer { out in
                        operation(profile, key, iv, input,
                                  abc_aes_mode_extensions_output(data: out.baseAddress, len: out.count), &written)
                    }
                }
            }
        }
        try check(status)
        result.removeLast(result.count - written)
        return result
    }
}
