import AbcKeyDerivation
import AbcKbkdfCtrHmacSha256
import AbcKbkdfCtrHmacSha384
import AbcKbkdfCtrHmacSha512
import AbcKbkdfCtrHmacSha3256
import AbcOneStepSha256
import AbcOneStepSha384
import AbcOneStepSha512
import AbcOneStepSha3256
import AbcOneStepHmacSha256
import AbcOneStepHmacSha384
import AbcOneStepHmacSha512
import AbcOneStepHmacSha3256
import AbcX963KdfSha256
import AbcX963KdfSha384
import AbcX963KdfSha512
import AbcX963KdfSha3256
import AbcTls13ExpandLabelSha256
import AbcTls13ExpandLabelSha384
import AbcKbkdfKmac128
import AbcKbkdfKmac256
import Foundation

enum CheckError: Error {
    case missingArgument
    case invalidFixture(Int)
    case unknownProfile(Substring)
    case mismatch(Substring, Int)
}

struct Input: Sendable {
    let secret, info, salt, label: [UInt8]
    let length: Int
}

let profiles: [(name: String, derive: @Sendable (Input) throws -> [UInt8])] = [
    ("kbkdf-ctr-hmac-sha256", { input in try AbcKbkdfCtrHmacSha256.derive(key: input.secret, info: input.info, length: input.length) }),
    ("kbkdf-ctr-hmac-sha384", { input in try AbcKbkdfCtrHmacSha384.derive(key: input.secret, info: input.info, length: input.length) }),
    ("kbkdf-ctr-hmac-sha512", { input in try AbcKbkdfCtrHmacSha512.derive(key: input.secret, info: input.info, length: input.length) }),
    ("kbkdf-ctr-hmac-sha3-256", { input in try AbcKbkdfCtrHmacSha3256.derive(key: input.secret, info: input.info, length: input.length) }),
    ("onestep-sha256", { input in try AbcOneStepSha256.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("onestep-sha384", { input in try AbcOneStepSha384.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("onestep-sha512", { input in try AbcOneStepSha512.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("onestep-sha3-256", { input in try AbcOneStepSha3256.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("onestep-hmac-sha256", { input in try AbcOneStepHmacSha256.derive(secret: input.secret, info: input.info, salt: input.salt, length: input.length) }),
    ("onestep-hmac-sha384", { input in try AbcOneStepHmacSha384.derive(secret: input.secret, info: input.info, salt: input.salt, length: input.length) }),
    ("onestep-hmac-sha512", { input in try AbcOneStepHmacSha512.derive(secret: input.secret, info: input.info, salt: input.salt, length: input.length) }),
    ("onestep-hmac-sha3-256", { input in try AbcOneStepHmacSha3256.derive(secret: input.secret, info: input.info, salt: input.salt, length: input.length) }),
    ("x963kdf-sha256", { input in try AbcX963KdfSha256.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("x963kdf-sha384", { input in try AbcX963KdfSha384.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("x963kdf-sha512", { input in try AbcX963KdfSha512.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("x963kdf-sha3-256", { input in try AbcX963KdfSha3256.derive(secret: input.secret, info: input.info, length: input.length) }),
    ("tls13-expand-label-sha256", { input in try AbcTls13ExpandLabelSha256.derive(secret: input.secret, label: input.label, context: input.info, length: input.length) }),
    ("tls13-expand-label-sha384", { input in try AbcTls13ExpandLabelSha384.derive(secret: input.secret, label: input.label, context: input.info, length: input.length) }),
    ("kbkdf-kmac128", { input in try AbcKbkdfKmac128.derive(key: input.secret, label: input.label, context: input.info, length: input.length) }),
    ("kbkdf-kmac256", { input in try AbcKbkdfKmac256.derive(key: input.secret, label: input.label, context: input.info, length: input.length) }),
]

func decodeHex(_ field: Substring, line: Int) throws -> [UInt8] {
    let bytes = Array(field.utf8)
    guard bytes.count.isMultiple(of: 2) else { throw CheckError.invalidFixture(line) }
    func nibble(_ digit: UInt8) throws -> UInt8 {
        switch digit {
        case 48...57: digit - 48
        case 97...102: digit - 87
        default: throw CheckError.invalidFixture(line)
        }
    }
    return try stride(from: 0, to: bytes.count, by: 2).map { i in
        try (nibble(bytes[i]) << 4) | nibble(bytes[i + 1])
    }
}

func vectors(_ file: String) throws {
    let text = try String(contentsOfFile: file, encoding: .ascii)
    var count = 0
    for (index, row) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
        if row.isEmpty || row.hasPrefix("#") { continue }
        let fields = row.split(separator: "|", omittingEmptySubsequences: false)
        let line = index + 1
        guard fields.count == 7, let length = Int(fields[5]) else { throw CheckError.invalidFixture(line) }
        guard let entry = profiles.first(where: { $0.name == fields[0] }) else {
            throw CheckError.unknownProfile(fields[0])
        }
        let input = try Input(secret: decodeHex(fields[1], line: line), info: decodeHex(fields[2], line: line),
                              salt: decodeHex(fields[3], line: line), label: decodeHex(fields[4], line: line),
                              length: length)
        let expected = try fields[6] == "!" ? nil : decodeHex(fields[6], line: line)
        let actual: [UInt8]?
        do {
            actual = try entry.derive(input)
        } catch KeyDerivationError.invalidLength, KeyDerivationError.invalidSecret, KeyDerivationError.invalidLabel {
            actual = nil
        }
        guard actual == expected else { throw CheckError.mismatch(fields[0], line) }
        count += 1
    }
    guard count != 0 else { throw CheckError.invalidFixture(0) }
    print("passed \(count) vectors")
}

func benchmark() throws {
    let info = Array("ABC benchmark context".utf8)
    let label = Array("ABC benchmark".utf8)
    let salt = [UInt8](repeating: 0xa5, count: 32)
    var checksum: UInt64 = 0
    print("profile,size,repetitions,elapsed_ns")
    for entry in profiles {
        let width = entry.name == "tls13-expand-label-sha384" ? 48 : 32
        let secret = (0..<width).map { UInt8($0) }
        for size in [32, 64, 1024] {
            let input = Input(secret: secret, info: info, salt: salt, label: label, length: size)
            for _ in 0..<3 { checksum &+= try UInt64(entry.derive(input)[0]) }
            let start = DispatchTime.now().uptimeNanoseconds
            var count = 0
            var elapsed: UInt64
            repeat {
                checksum &+= try UInt64(entry.derive(input)[0])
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
