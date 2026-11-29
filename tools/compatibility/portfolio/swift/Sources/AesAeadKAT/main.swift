import AbcAes192Gcm
import AbcAes128Ccm
import AbcAes192Ccm
import AbcAes256Ccm
import Foundation

enum CheckError: Error {
    case missingFixture
    case format(Int)
    case mismatch(Int)
}

func decode(_ text: Substring, line: Int) throws -> [UInt8] {
    let raw = Array(text.utf8)
    guard raw.count.isMultiple(of: 2) else { throw CheckError.format(line) }
    func nibble(_ byte: UInt8) throws -> UInt8 {
        switch byte {
        case 48...57: return byte - 48
        case 97...102: return byte - 87
        default: throw CheckError.format(line)
        }
    }
    return try stride(from: 0, to: raw.count, by: 2).map { i in
        try (nibble(raw[i]) << 4) | nibble(raw[i + 1])
    }
}

guard CommandLine.arguments.count == 2 else { throw CheckError.missingFixture }
let content = try String(contentsOfFile: CommandLine.arguments[1], encoding: .ascii)
var count = 0
for (index, row) in content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
    if row.isEmpty || row.hasPrefix("#") { continue }
    let fields = row.split(separator: "|", omittingEmptySubsequences: false)
    let line = index + 1
    guard fields.count == 7 else { throw CheckError.format(line) }
    let inputs = try fields[2...5].map { try decode($0, line: line) }
    let actual: [UInt8]?
    switch (fields[0], fields[1]) {
    case ("aes192-gcm", "seal"):
        actual = try AbcAes192Gcm.seal(key: inputs[0], nonce: inputs[1], aad: inputs[2], plaintext: inputs[3])
    case ("aes192-gcm", "open"):
        actual = try AbcAes192Gcm.open(key: inputs[0], nonce: inputs[1], aad: inputs[2], packet: inputs[3])
    case ("aes128-ccm", "seal"):
        actual = try AbcAes128Ccm.seal(key: inputs[0], nonce: inputs[1], aad: inputs[2], plaintext: inputs[3])
    case ("aes128-ccm", "open"):
        actual = try AbcAes128Ccm.open(key: inputs[0], nonce: inputs[1], aad: inputs[2], packet: inputs[3])
    case ("aes192-ccm", "seal"):
        actual = try AbcAes192Ccm.seal(key: inputs[0], nonce: inputs[1], aad: inputs[2], plaintext: inputs[3])
    case ("aes192-ccm", "open"):
        actual = try AbcAes192Ccm.open(key: inputs[0], nonce: inputs[1], aad: inputs[2], packet: inputs[3])
    case ("aes256-ccm", "seal"):
        actual = try AbcAes256Ccm.seal(key: inputs[0], nonce: inputs[1], aad: inputs[2], plaintext: inputs[3])
    case ("aes256-ccm", "open"):
        actual = try AbcAes256Ccm.open(key: inputs[0], nonce: inputs[1], aad: inputs[2], packet: inputs[3])
    default: throw CheckError.format(line)
    }
    let expected = fields[6] == "!" ? nil : try decode(fields[6], line: line)
    guard actual == expected else { throw CheckError.mismatch(line) }
    count += 1
}
guard count > 0 else { throw CheckError.missingFixture }

print("passed \(count) vectors")
