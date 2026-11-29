import CAbcAesModes

public enum AesModesError: Error {
    case invalidParameters
    case providerFailure
}

public enum AesModes {
    public static var providerVersion: String { String(cString: abc_aes_modes_provider()) }

    public static func seal(profile: Int32, key: [UInt8], context: [UInt8],
                            input: [UInt8]) throws -> [UInt8] {
        guard let sealed = try apply(profile, 0, key, context, input) else {
            throw AesModesError.providerFailure
        }
        return sealed
    }

    public static func open(profile: Int32, key: [UInt8], context: [UInt8],
                            input: [UInt8]) throws -> [UInt8]? {
        try apply(profile, 1, key, context, input)
    }

    private static func check(_ status: abc_aes_modes_status) throws {
        if status == ABC_AES_MODES_INVALID { throw AesModesError.invalidParameters }
        if status != ABC_AES_MODES_OK { throw AesModesError.providerFailure }
    }

    private static func apply(_ profile: Int32, _ opening: Int32, _ key: [UInt8],
                              _ context: [UInt8], _ input: [UInt8]) throws -> [UInt8]? {
        var capacity = 0
        let sizing = abc_aes_modes_capacity(profile, opening, input.count, &capacity)
        if sizing == ABC_AES_MODES_AUTH_FAILED { return nil }
        try check(sizing)

        var result = [UInt8](repeating: 0, count: capacity)
        var written = 0
        let operation = opening == 1 ? abc_aes_modes_open : abc_aes_modes_seal
        let status = key.withUnsafeBufferPointer { keyBuffer in
            context.withUnsafeBufferPointer { contextBuffer in
                input.withUnsafeBufferPointer { inputBuffer in
                    result.withUnsafeMutableBufferPointer { outputBuffer in
                        operation(profile, abc_aes_modes_input(data: keyBuffer.baseAddress, len: keyBuffer.count),
                                  abc_aes_modes_input(data: contextBuffer.baseAddress, len: contextBuffer.count),
                                  abc_aes_modes_input(data: inputBuffer.baseAddress, len: inputBuffer.count),
                                  abc_aes_modes_output(data: outputBuffer.baseAddress, len: outputBuffer.count),
                                  &written)
                    }
                }
            }
        }
        if status == ABC_AES_MODES_AUTH_FAILED { return nil }
        try check(status)
        result.removeLast(result.count - written)
        return result
    }
}
