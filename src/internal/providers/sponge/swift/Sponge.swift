import AbcKeccakP1600Swift

public enum SpongeProfileError: Error {
    case invalidOutputLength
    case invalidBlockSize
    case invalidDomain
}

public enum SpongeStrength: Sendable {
    case bits128
    case bits256

    fileprivate var rate: Int { self == .bits128 ? 168 : 136 }
    fileprivate var chainingBytes: Int { self == .bits128 ? 32 : 64 }
}

private struct KeccakSponge {
    let strength: SpongeStrength
    let reduced: Bool
    private var lanes = [UInt64](repeating: 0, count: KeccakP1600.laneCount)
    private var offset = 0

    init(_ strength: SpongeStrength, reduced: Bool = false) {
        self.strength = strength
        self.reduced = reduced
    }

    private mutating func permute() throws {
        if reduced {
            try KeccakP1600.permute12(&lanes)
        } else {
            try KeccakP1600.permute(&lanes)
        }
    }

    private mutating func add(_ byte: UInt8, at index: Int) {
        lanes[index / 8] ^= UInt64(byte) << (8 * (index % 8))
    }

    mutating func absorb(_ bytes: ArraySlice<UInt8>) throws {
        let rate = strength.rate
        var input = bytes
        if offset != 0 {
            let count = min(input.count, rate - offset)
            for byte in input.prefix(count) {
                add(byte, at: offset)
                offset += 1
            }
            if offset != rate { return }
            try permute()
            offset = 0
            input = input.dropFirst(count)
        }
        while input.count >= rate {
            let start = input.startIndex
            for lane in 0..<(rate / 8) {
                let index = start + 8 * lane
                lanes[lane] ^= littleEndian(input[index..<(index + 8)])
            }
            try permute()
            input = input.dropFirst(rate)
        }
        for byte in input {
            add(byte, at: offset)
            offset += 1
        }
    }

    mutating func bytepadEnd() throws {
        if offset != 0 {
            try permute()
            offset = 0
        }
    }

    mutating func finish(domain: UInt8, length: Int) throws -> [UInt8] {
        var output = [UInt8](repeating: 0, count: length)
        let rate = strength.rate
        add(domain, at: offset)
        add(0x80, at: rate - 1)
        var written = 0
        while written < length {
            try permute()
            let count = min(rate, length - written)
            for index in 0..<count {
                output[written + index] = UInt8(truncatingIfNeeded: lanes[index / 8] >> (8 * (index % 8)))
            }
            written += count
        }
        return output
    }
}

private func littleEndian(_ bytes: ArraySlice<UInt8>) -> UInt64 {
    var word: UInt64 = 0
    for (index, byte) in bytes.enumerated() {
        word |= UInt64(byte) << (8 * index)
    }
    return word
}

private func encode(_ value: UInt64, left: Bool = false, kangaroo: Bool = false) -> [UInt8] {
    let bytes = (UInt64.bitWidth - value.leadingZeroBitCount + 7) / 8
    let width = kangaroo ? bytes : max(1, bytes)
    var result = [UInt8](repeating: 0, count: width + 1)
    for i in 0..<width {
        result[i + (left ? 1 : 0)] = UInt8(truncatingIfNeeded: value >> (8 * (width - 1 - i)))
    }
    result[left ? 0 : width] = UInt8(width)
    return result
}

private func bitLength(_ bytes: Int) throws -> UInt64 {
    guard bytes >= 0 else { throw SpongeProfileError.invalidOutputLength }
    let (bits, overflow) = UInt64(bytes).multipliedReportingOverflow(by: 8)
    guard !overflow else { throw SpongeProfileError.invalidOutputLength }
    return bits
}

private func absorbString(_ value: [UInt8], into sponge: inout KeccakSponge) throws {
    try sponge.absorb(encode(bitLength(value.count), left: true)[...])
    try sponge.absorb(value[...])
}

private func customized(_ strength: SpongeStrength, name: [UInt8], custom: [UInt8]) throws -> KeccakSponge {
    var sponge = KeccakSponge(strength)
    try sponge.absorb(encode(UInt64(strength.rate), left: true)[...])
    try absorbString(name, into: &sponge)
    try absorbString(custom, into: &sponge)
    try sponge.bytepadEnd()
    return sponge
}

private func absorbOutputLength(_ length: Int, xof: Bool, into sponge: inout KeccakSponge) throws {
    guard length >= 0 else { throw SpongeProfileError.invalidOutputLength }
    let framed = try (xof ? 0 : bitLength(length))
    try sponge.absorb(encode(framed)[...])
}

private struct AsconState {
    var a: UInt64
    var b: UInt64 = 0
    var c: UInt64 = 0
    var d: UInt64 = 0
    var e: UInt64 = 0

    mutating func permute() {
        for round in 0..<12 {
            c ^= UInt64(((15 - round) << 4) | round)
            a ^= e
            e ^= d
            c ^= b
            let t0 = a ^ (~b & c), t1 = b ^ (~c & d), t2 = c ^ (~d & e)
            let t3 = d ^ (~e & a), t4 = e ^ (~a & b)
            a = t0 ^ t4
            b = t1 ^ t0
            c = ~t2
            d = t3 ^ t2
            e = t4
            a ^= rotate(a, 19) ^ rotate(a, 28)
            b ^= rotate(b, 61) ^ rotate(b, 39)
            c ^= rotate(c, 1) ^ rotate(c, 6)
            d ^= rotate(d, 10) ^ rotate(d, 17)
            e ^= rotate(e, 7) ^ rotate(e, 41)
        }
    }

    private func rotate(_ word: UInt64, _ distance: Int) -> UInt64 {
        (word >> distance) | (word << (64 - distance))
    }
}

private func ascon(_ message: [UInt8], iv: UInt64, length: Int) -> [UInt8] {
    var state = AsconState(a: iv)
    state.permute()
    var tail = message[...]
    while tail.count >= 8 {
        state.a ^= littleEndian(tail.prefix(8))
        state.permute()
        tail = tail.dropFirst(8)
    }
    state.a ^= littleEndian(tail) ^ (UInt64(1) << (8 * tail.count))

    var output = [UInt8](repeating: 0, count: length)
    var written = 0
    while written < length {
        state.permute()
        let count = min(8, length - written)
        for index in 0..<count {
            output[written + index] = UInt8(truncatingIfNeeded: state.a >> (8 * index))
        }
        written += count
    }
    return output
}

public enum AbcSponge {
    public static func cshake(_ strength: SpongeStrength, message: [UInt8], name: [UInt8], custom: [UInt8],
                              length: Int) throws -> [UInt8] {
        guard length >= 0 else { throw SpongeProfileError.invalidOutputLength }
        let isShake = name.isEmpty && custom.isEmpty
        var sponge = try (isShake ? KeccakSponge(strength) : customized(strength, name: name, custom: custom))
        try sponge.absorb(message[...])
        return try sponge.finish(domain: isShake ? 0x1f : 0x04, length: length)
    }

    public static func kmac(_ strength: SpongeStrength, xof: Bool, key: [UInt8], message: [UInt8],
                            custom: [UInt8], length: Int) throws -> [UInt8] {
        var sponge = try customized(strength, name: Array("KMAC".utf8), custom: custom)
        try sponge.absorb(encode(UInt64(strength.rate), left: true)[...])
        try absorbString(key, into: &sponge)
        try sponge.bytepadEnd()
        try sponge.absorb(message[...])
        try absorbOutputLength(length, xof: xof, into: &sponge)
        return try sponge.finish(domain: 0x04, length: length)
    }

    public static func tuplehash(_ strength: SpongeStrength, xof: Bool, items: [[UInt8]], custom: [UInt8],
                                 length: Int) throws -> [UInt8] {
        var sponge = try customized(strength, name: Array("TupleHash".utf8), custom: custom)
        for item in items {
            try absorbString(item, into: &sponge)
        }
        try absorbOutputLength(length, xof: xof, into: &sponge)
        return try sponge.finish(domain: 0x04, length: length)
    }

    public static func parallelhash(_ strength: SpongeStrength, xof: Bool, message: [UInt8], blockSize: Int,
                                    custom: [UInt8], length: Int) throws -> [UInt8] {
        guard blockSize > 0 else { throw SpongeProfileError.invalidBlockSize }
        var root = try customized(strength, name: Array("ParallelHash".utf8), custom: custom)
        try root.absorb(encode(UInt64(blockSize), left: true)[...])
        var pending = message[...]
        var leaves: UInt64 = 0
        while !pending.isEmpty {
            let part = pending.prefix(blockSize)
            var leaf = KeccakSponge(strength)
            try leaf.absorb(part)
            try root.absorb(leaf.finish(domain: 0x1f, length: strength.chainingBytes)[...])
            pending = pending.dropFirst(part.count)
            leaves += 1
        }
        try root.absorb(encode(leaves)[...])
        try absorbOutputLength(length, xof: xof, into: &root)
        return try root.finish(domain: 0x04, length: length)
    }

    public static func turboshake(_ strength: SpongeStrength, message: [UInt8], domain: UInt8,
                                  length: Int) throws -> [UInt8] {
        guard length > 0 else { throw SpongeProfileError.invalidOutputLength }
        guard domain > 0 && domain < 0x80 else { throw SpongeProfileError.invalidDomain }
        var sponge = KeccakSponge(strength, reduced: true)
        try sponge.absorb(message[...])
        return try sponge.finish(domain: domain, length: length)
    }

    public static func kangarootwelve(_ strength: SpongeStrength, message: [UInt8], custom: [UInt8],
                                      length: Int) throws -> [UInt8] {
        guard length > 0 else { throw SpongeProfileError.invalidOutputLength }
        let blockSize = 8192
        var root = KeccakSponge(strength, reduced: true)
        var leaf = KeccakSponge(strength, reduced: true)
        var rootSpace = blockSize, leafSize = 0
        var leaves: UInt64 = 0
        var tree = false
        func finishLeaf() throws {
            try root.absorb(leaf.finish(domain: 0x0b, length: strength.chainingBytes)[...])
            leaf = KeccakSponge(strength, reduced: true)
            leafSize = 0
            leaves += 1
        }

        for var part in [message[...], custom[...], encode(UInt64(custom.count), kangaroo: true)[...]] {
            if rootSpace != 0 {
                let count = min(rootSpace, part.count)
                try root.absorb(part.prefix(count))
                part = part.dropFirst(count)
                rootSpace -= count
            }
            if !part.isEmpty && !tree {
                let marker: [UInt8] = [3, 0, 0, 0, 0, 0, 0, 0]
                try root.absorb(marker[...])
                tree = true
            }
            while !part.isEmpty {
                let count = min(blockSize - leafSize, part.count)
                try leaf.absorb(part.prefix(count))
                part = part.dropFirst(count)
                leafSize += count
                if leafSize == blockSize { try finishLeaf() }
            }
        }
        if !tree {
            return try root.finish(domain: 0x07, length: length)
        }
        if leafSize != 0 { try finishLeaf() }
        try root.absorb(encode(leaves, kangaroo: true)[...])
        let terminator: [UInt8] = [0xff, 0xff]
        try root.absorb(terminator[...])
        return try root.finish(domain: 0x06, length: length)
    }

    public static func asconHash256(_ message: [UInt8]) -> [UInt8] {
        ascon(message, iv: 0x0000080100cc0002, length: 32)
    }

    public static func asconXof128(_ message: [UInt8], length: Int) throws -> [UInt8] {
        guard length > 0 else { throw SpongeProfileError.invalidOutputLength }
        return ascon(message, iv: 0x0000080000cc0003, length: length)
    }
}
