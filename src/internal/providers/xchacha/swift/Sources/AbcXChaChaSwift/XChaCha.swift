import AbcChaCha20Swift
import AbcChaCha20Poly1305Swift

public enum XChaChaError: Error {
    case invalidKeyLength, invalidNonceLength, inputTooLong, counterExhausted
}

public enum XChaCha {
    public static let keyBytes = 32
    public static let nonceBytes = 24
    public static let tagBytes = 16
    private static let maxLength = Int(Int32.max)

    public static func xor(key: [UInt8], nonce: [UInt8], counter: UInt32,
                           input: [UInt8]) throws -> [UInt8] {
        try validate(key, nonce)
        guard input.count <= maxLength else { throw XChaChaError.inputTooLong }
        guard ChaCha20.fitsCounter(UInt64(input.count), counter) else { throw XChaChaError.counterExhausted }
        let (subkey, innerNonce) = derive(key, nonce)
        return try ChaCha20.xor(key: subkey, nonce: innerNonce, counter: counter, input: input)
    }

    public static func seal(key: [UInt8], nonce: [UInt8], aad: [UInt8],
                            plaintext: [UInt8]) throws -> [UInt8] {
        try validate(key, nonce)
        guard aad.count <= maxLength, plaintext.count <= maxLength - tagBytes else {
            throw XChaChaError.inputTooLong
        }
        let (subkey, innerNonce) = derive(key, nonce)
        let sealed = try ChaCha20Poly1305.seal(key: subkey, nonce: innerNonce, aad: aad, plaintext: plaintext)
        return sealed.ciphertext + sealed.tag
    }

    public static func open(key: [UInt8], nonce: [UInt8], aad: [UInt8],
                            packet: [UInt8]) throws -> [UInt8]? {
        try validate(key, nonce)
        guard aad.count <= maxLength, packet.count <= maxLength else { throw XChaChaError.inputTooLong }
        guard packet.count >= tagBytes else { return nil }
        let (subkey, innerNonce) = derive(key, nonce)
        return try ChaCha20Poly1305.open(key: subkey, nonce: innerNonce, aad: aad,
                                        ciphertext: Array(packet.dropLast(tagBytes)), tag: Array(packet.suffix(tagBytes)))
    }

    private static func validate(_ key: [UInt8], _ nonce: [UInt8]) throws {
        guard key.count == keyBytes else { throw XChaChaError.invalidKeyLength }
        guard nonce.count == nonceBytes else { throw XChaChaError.invalidNonceLength }
    }

    private static func derive(_ key: [UInt8], _ nonce: [UInt8]) -> ([UInt8], [UInt8]) {
        var state: [UInt32] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
        for offset in stride(from: 0, to: keyBytes, by: 4) { state.append(load(key, offset)) }
        for offset in stride(from: 0, to: 16, by: 4) { state.append(load(nonce, offset)) }
        for _ in 0..<10 {
            quarter(&state, 0, 4, 8, 12)
            quarter(&state, 1, 5, 9, 13)
            quarter(&state, 2, 6, 10, 14)
            quarter(&state, 3, 7, 11, 15)
            quarter(&state, 0, 5, 10, 15)
            quarter(&state, 1, 6, 11, 12)
            quarter(&state, 2, 7, 8, 13)
            quarter(&state, 3, 4, 9, 14)
        }
        var subkey: [UInt8] = []
        subkey.reserveCapacity(keyBytes)
        for index in [0, 1, 2, 3, 12, 13, 14, 15] {
            for shift in [0, 8, 16, 24] { subkey.append(UInt8(truncatingIfNeeded: state[index] >> shift)) }
        }
        return (subkey, [0, 0, 0, 0] + Array(nonce.suffix(8)))
    }

    private static func load(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8 |
            UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
    }

    private static func rotate(_ word: UInt32, _ amount: Int) -> UInt32 {
        (word << amount) | (word >> (32 - amount))
    }

    private static func quarter(_ state: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        var (first, second, third, fourth) = (state[a], state[b], state[c], state[d])
        first &+= second
        fourth = rotate(fourth ^ first, 16)
        third &+= fourth
        second = rotate(second ^ third, 12)
        first &+= second
        fourth = rotate(fourth ^ first, 8)
        third &+= fourth
        second = rotate(second ^ third, 7)
        state[a] = first
        state[b] = second
        state[c] = third
        state[d] = fourth
    }
}
