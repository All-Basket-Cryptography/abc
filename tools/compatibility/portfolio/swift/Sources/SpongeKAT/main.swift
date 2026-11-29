import AbcSponge
import AbcCShake128
import AbcCShake256
import AbcKmac128
import AbcKmac256
import AbcKmacXof128
import AbcKmacXof256
import AbcTupleHash128
import AbcTupleHash256
import AbcTupleHashXof128
import AbcTupleHashXof256
import AbcParallelHash128
import AbcParallelHash256
import AbcParallelHashXof128
import AbcParallelHashXof256
import AbcTurboShake128
import AbcTurboShake256
import AbcKt128
import AbcKt256
import AbcAsconHash256
import AbcAsconXof128
import Foundation

enum CheckError: Error {
    case missingArgument
    case invalidFixture(Int)
    case unknownProfile(Substring)
    case mismatch(Substring, Int)
}

struct Input: Sendable {
    let message, name, custom, key: [UInt8]
    let items: [[UInt8]]
    let blockSize: Int
    let domain: UInt8
    let length: Int
}

let profiles: [(name: String, output: @Sendable (Input) throws -> [UInt8])] = [
    ("cshake128", { input in try AbcCShake128.digest(message: input.message, name: input.name, custom: input.custom, length: input.length) }),
    ("cshake256", { input in try AbcCShake256.digest(message: input.message, name: input.name, custom: input.custom, length: input.length) }),
    ("kmac128", { input in try AbcKmac128.authenticate(key: input.key, message: input.message, custom: input.custom, length: input.length) }),
    ("kmac256", { input in try AbcKmac256.authenticate(key: input.key, message: input.message, custom: input.custom, length: input.length) }),
    ("kmacxof128", { input in try AbcKmacXof128.authenticate(key: input.key, message: input.message, custom: input.custom, length: input.length) }),
    ("kmacxof256", { input in try AbcKmacXof256.authenticate(key: input.key, message: input.message, custom: input.custom, length: input.length) }),
    ("tuplehash128", { input in try AbcTupleHash128.digest(items: input.items, custom: input.custom, length: input.length) }),
    ("tuplehash256", { input in try AbcTupleHash256.digest(items: input.items, custom: input.custom, length: input.length) }),
    ("tuplehashxof128", { input in try AbcTupleHashXof128.digest(items: input.items, custom: input.custom, length: input.length) }),
    ("tuplehashxof256", { input in try AbcTupleHashXof256.digest(items: input.items, custom: input.custom, length: input.length) }),
    ("parallelhash128", { input in try AbcParallelHash128.digest(message: input.message, blockSize: input.blockSize, custom: input.custom, length: input.length) }),
    ("parallelhash256", { input in try AbcParallelHash256.digest(message: input.message, blockSize: input.blockSize, custom: input.custom, length: input.length) }),
    ("parallelhashxof128", { input in try AbcParallelHashXof128.digest(message: input.message, blockSize: input.blockSize, custom: input.custom, length: input.length) }),
    ("parallelhashxof256", { input in try AbcParallelHashXof256.digest(message: input.message, blockSize: input.blockSize, custom: input.custom, length: input.length) }),
    ("turboshake128", { input in try AbcTurboShake128.digest(message: input.message, domain: input.domain, length: input.length) }),
    ("turboshake256", { input in try AbcTurboShake256.digest(message: input.message, domain: input.domain, length: input.length) }),
    ("kt128", { input in try AbcKt128.digest(message: input.message, custom: input.custom, length: input.length) }),
    ("kt256", { input in try AbcKt256.digest(message: input.message, custom: input.custom, length: input.length) }),
    ("ascon-hash256", { input in AbcAsconHash256.digest(message: input.message) }),
    ("ascon-xof128", { input in try AbcAsconXof128.digest(message: input.message, length: input.length) }),
]

func decodeHex(_ value: Substring, line: Int) throws -> [UInt8] {
    let bytes = Array(value.utf8)
    guard bytes.count.isMultiple(of: 2) else { throw CheckError.invalidFixture(line) }
    func nibble(_ digit: UInt8) throws -> UInt8 {
        switch digit {
        case 48...57: digit - 48
        case 97...102: digit - 87
        default: throw CheckError.invalidFixture(line)
        }
    }
    return try stride(from: 0, to: bytes.count, by: 2).map { index in
        try (nibble(bytes[index]) << 4) | nibble(bytes[index + 1])
    }
}

func vectors(_ file: String) throws {
    let text = try String(contentsOfFile: file, encoding: .ascii)
    var count = 0
    for (index, row) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
        if row.isEmpty || row.hasPrefix("#") { continue }
        let fields = row.split(separator: "|", omittingEmptySubsequences: false)
        let line = index + 1
        guard fields.count == 10, let block = Int(fields[6]), let domain = UInt8(fields[7]),
              let length = Int(fields[8]) else { throw CheckError.invalidFixture(line) }
        guard let entry = profiles.first(where: { $0.name == fields[0] }) else {
            throw CheckError.unknownProfile(fields[0])
        }
        let items = try fields[5] == "-" ? [] : fields[5].split(separator: ",", omittingEmptySubsequences: false)
            .map { try decodeHex($0, line: line) }
        let input = try Input(message: decodeHex(fields[1], line: line), name: decodeHex(fields[2], line: line),
                              custom: decodeHex(fields[3], line: line), key: decodeHex(fields[4], line: line),
                              items: items, blockSize: block, domain: domain, length: length)
        let expected = try fields[9] == "!" ? nil : decodeHex(fields[9], line: line)
        let actual: [UInt8]?
        do {
            actual = try entry.output(input)
        } catch is SpongeProfileError {
            actual = nil
        }
        guard actual == expected else { throw CheckError.mismatch(fields[0], line) }
        count += 1
    }
    guard count != 0 else { throw CheckError.invalidFixture(0) }
    print("passed \(count) vectors")
}

func benchmark() throws {
    let custom = Array("ABC benchmark".utf8)
    let key = [UInt8](repeating: 0xa5, count: 32)
    var checksum: UInt64 = 0
    print("profile,size,repetitions,elapsed_ns")
    for entry in profiles {
        for size in [64, 4096, 65536] {
            let message = (0..<size).map { UInt8($0 % 251) }
            let input = Input(message: message, name: [], custom: custom, key: key, items: [message],
                              blockSize: 8192, domain: 0x1f, length: 32)
            for _ in 0..<3 { checksum &+= try UInt64(entry.output(input)[0]) }
            let start = DispatchTime.now().uptimeNanoseconds
            var count = 0
            var elapsed: UInt64
            repeat {
                checksum &+= try UInt64(entry.output(input)[0])
                count += 1
                elapsed = DispatchTime.now().uptimeNanoseconds - start
            } while elapsed < 50_000_000
            print("\(entry.name),\(size),\(count),\(elapsed)")
        }
    }
    FileHandle.standardError.write(Data("benchmark checksum \(checksum)\n".utf8))
}

guard CommandLine.arguments.count == 2 else { throw CheckError.missingArgument }
if CommandLine.arguments[1] == "--benchmark" {
    try benchmark()
} else {
    try vectors(CommandLine.arguments[1])
}
