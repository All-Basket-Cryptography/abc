import AbcXChaChaSwift

public enum AbcXchacha20 {
    public typealias Failure = XChaChaError

    public static func xor(key: [UInt8], nonce: [UInt8], counter: UInt32, input: [UInt8]) throws -> [UInt8] {
        try XChaCha.xor(key: key, nonce: nonce, counter: counter, input: input)
    }
}
