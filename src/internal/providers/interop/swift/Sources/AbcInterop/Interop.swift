import CAbcInterop

public enum InteropError: Error {
    case invalidParameters
    case providerFailure
}

public enum Interop {
    public static var providerVersion: String { String(cString: abc_interop_provider()) }

    public static func run(profile: Int32, key: [UInt8], input: [UInt8],
                           context: [UInt8], factor: UInt64, size: Int) throws -> [UInt8] {
        guard size >= 0 else { throw InteropError.invalidParameters }
        return try key.withUnsafeBufferPointer { keyBuffer in
            try input.withUnsafeBufferPointer { inputBuffer in
                try context.withUnsafeBufferPointer { contextBuffer in
                    let keyView = abc_interop_input(data: keyBuffer.baseAddress, len: keyBuffer.count)
                    let inputView = abc_interop_input(data: inputBuffer.baseAddress, len: inputBuffer.count)
                    let contextView = abc_interop_input(data: contextBuffer.baseAddress, len: contextBuffer.count)
                    let capacity = abc_interop_capacity(profile, keyView, inputView, contextView, factor, size)
                    guard capacity >= 0 else { throw InteropError.invalidParameters }
                    var result = [UInt8](repeating: 0, count: capacity)
                    let status = result.withUnsafeMutableBufferPointer { outputBuffer in
                        abc_interop_run(profile, keyView, inputView, contextView, factor, size,
                                        abc_interop_output(data: outputBuffer.baseAddress, len: outputBuffer.count))
                    }
                    if status == ABC_INTEROP_INVALID { throw InteropError.invalidParameters }
                    guard status == ABC_INTEROP_OK else { throw InteropError.providerFailure }
                    return result
                }
            }
        }
    }
}
