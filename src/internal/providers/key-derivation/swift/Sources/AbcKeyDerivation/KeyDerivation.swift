import AbcSponge
import CAbcKeyDerivationOpenSSL

public enum KeyDerivationError: Error {
    case invalidLength
    case invalidSecret
    case invalidLabel
    case providerFailure
}

public enum KdfHash: Sendable {
    case sha256, sha384, sha512, sha3_256

    fileprivate var name: String {
        switch self {
        case .sha256: "SHA256"
        case .sha384: "SHA384"
        case .sha512: "SHA512"
        case .sha3_256: "SHA3-256"
        }
    }

    fileprivate var width: Int {
        switch self {
        case .sha256, .sha3_256: 32
        case .sha384: 48
        case .sha512: 64
        }
    }

    fileprivate var blockSize: Int {
        switch self {
        case .sha256: 64
        case .sha384, .sha512: 128
        case .sha3_256: 136
        }
    }
}

private func cleanse(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { raw in
        if let base = raw.baseAddress { OPENSSL_cleanse(base, raw.count) }
    }
}

private func hashDigest(_ digest: KdfHash, _ message: ArraySlice<UInt8>) throws -> [UInt8] {
    var output = [UInt8](repeating: 0, count: digest.width)
    var written = 0
    let success = digest.name.withCString { name in
        message.withUnsafeBufferPointer { input in
            output.withUnsafeMutableBufferPointer { result in
                EVP_Q_digest(nil, name, nil, input.baseAddress, input.count, result.baseAddress, &written) == 1
            }
        }
    }
    guard success, written == digest.width else {
        cleanse(&output)
        throw KeyDerivationError.providerFailure
    }
    return output
}

private func mac(_ digest: KdfHash, key: [UInt8], message: ArraySlice<UInt8>) throws -> [UInt8] {
    var output = [UInt8](repeating: 0, count: digest.width)
    var written = 0
    let success = digest.name.withCString { name in
        key.withUnsafeBytes { secret in
            message.withUnsafeBufferPointer { data in
                output.withUnsafeMutableBufferPointer { result in
                    EVP_Q_mac(nil, "HMAC", nil, name, nil, secret.baseAddress, secret.count,
                              data.baseAddress, data.count, result.baseAddress, result.count, &written) != nil
                }
            }
        }
    }
    guard success, written == digest.width else {
        cleanse(&output)
        throw KeyDerivationError.providerFailure
    }
    return output
}

private func validate(_ secret: [UInt8], length: Int) throws {
    guard !secret.isEmpty else { throw KeyDerivationError.invalidSecret }
    guard (1...0x1fffffff).contains(length) else { throw KeyDerivationError.invalidLength }
}

private func writeCounter(_ counter: UInt32, into frame: inout [UInt8], at offset: Int) {
    for index in 0..<4 {
        frame[offset + index] = UInt8(truncatingIfNeeded: counter >> (24 - 8 * index))
    }
}

private func collect(_ length: Int, _ blockFor: (UInt32) throws -> [UInt8]) throws -> [UInt8] {
    var output = [UInt8]()
    output.reserveCapacity(length)
    var counter: UInt32 = 1
    do {
        while output.count < length {
            var block = try blockFor(counter)
            output.append(contentsOf: block.prefix(length - output.count))
            cleanse(&block)
            counter += 1
        }
    } catch {
        cleanse(&output)
        throw error
    }
    return output
}

private func counterFrame(secret: [UInt8], info: [UInt8], secretFirst: Bool) -> [UInt8] {
    var result = [UInt8]()
    result.reserveCapacity(secret.count + 4 + info.count)
    if secretFirst { result.append(contentsOf: secret) }
    result.append(contentsOf: repeatElement(0, count: 4))
    if !secretFirst { result.append(contentsOf: secret) }
    result.append(contentsOf: info)
    return result
}

private func hashCounter(_ digest: KdfHash, secret: [UInt8], info: [UInt8],
                         length: Int, secretFirst: Bool) throws -> [UInt8] {
    try validate(secret, length: length)
    var frame = counterFrame(secret: secret, info: info, secretFirst: secretFirst)
    defer { cleanse(&frame) }
    let offset = secretFirst ? secret.count : 0
    return try collect(length) { index in
        writeCounter(index, into: &frame, at: offset)
        return try hashDigest(digest, frame[...])
    }
}

public enum AbcKeyDerivation {
    public static func counter(_ digest: KdfHash, key: [UInt8], info: [UInt8],
                               length: Int) throws -> [UInt8] {
        try validate(key, length: length)
        var frame = counterFrame(secret: [], info: info, secretFirst: false)
        return try collect(length) { index in
            writeCounter(index, into: &frame, at: 0)
            return try mac(digest, key: key, message: frame[...])
        }
    }

    public static func oneStep(_ digest: KdfHash, secret: [UInt8], info: [UInt8],
                               length: Int) throws -> [UInt8] {
        try hashCounter(digest, secret: secret, info: info, length: length, secretFirst: false)
    }

    public static func oneStepHmac(_ digest: KdfHash, secret: [UInt8], info: [UInt8], salt: [UInt8],
                                   length: Int) throws -> [UInt8] {
        try validate(secret, length: length)
        let key = salt.isEmpty ? [UInt8](repeating: 0, count: digest.blockSize) : salt
        var frame = counterFrame(secret: secret, info: info, secretFirst: false)
        defer { cleanse(&frame) }
        return try collect(length) { index in
            writeCounter(index, into: &frame, at: 0)
            return try mac(digest, key: key, message: frame[...])
        }
    }

    public static func x963(_ digest: KdfHash, secret: [UInt8], info: [UInt8],
                            length: Int) throws -> [UInt8] {
        try hashCounter(digest, secret: secret, info: info, length: length, secretFirst: true)
    }

    public static func tlsLabel(_ digest: KdfHash, secret: [UInt8], label: [UInt8], context: [UInt8],
                                length: Int) throws -> [UInt8] {
        try validate(secret, length: length)
        guard secret.count == digest.width else { throw KeyDerivationError.invalidSecret }
        guard (1...249).contains(label.count), context.count <= 255 else { throw KeyDerivationError.invalidLabel }
        guard length <= 255 * digest.width else { throw KeyDerivationError.invalidLength }

        let prefix = Array("tls13 ".utf8)
        var frame = [UInt8](repeating: 0, count: digest.width)
        defer { cleanse(&frame) }
        frame.reserveCapacity(digest.width + 5 + prefix.count + label.count + context.count)
        frame.append(UInt8(length >> 8))
        frame.append(UInt8(truncatingIfNeeded: length))
        frame.append(UInt8(prefix.count + label.count))
        frame.append(contentsOf: prefix)
        frame.append(contentsOf: label)
        frame.append(UInt8(context.count))
        frame.append(contentsOf: context)
        frame.append(0)
        return try collect(length) { index in
            frame[frame.count - 1] = UInt8(index)
            let block = try mac(digest, key: secret, message: frame.dropFirst(index == 1 ? digest.width : 0))
            frame.replaceSubrange(0..<digest.width, with: block)
            return block
        }
    }

    public static func kmac(_ strength: SpongeStrength, key: [UInt8], label: [UInt8], context: [UInt8],
                            length: Int) throws -> [UInt8] {
        try validate(key, length: length)
        guard key.count >= (strength == .bits128 ? 16 : 32) else { throw KeyDerivationError.invalidSecret }
        return try AbcSponge.kmac(strength, xof: false, key: key, message: context, custom: label, length: length)
    }
}
