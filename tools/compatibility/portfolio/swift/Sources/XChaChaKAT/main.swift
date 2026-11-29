import AbcXchacha20
import AbcXchacha20Poly1305
import Foundation

enum FixtureError: Error {
    case missingPath, invalidHex, row(Int), empty
}

func decode(_ hex: Substring) throws -> [UInt8] {
    guard hex.utf8.count.isMultiple(of: 2) else { throw FixtureError.invalidHex }
    var result: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<next], radix: 16) else { throw FixtureError.invalidHex }
        result.append(byte)
        index = next
    }
    return result
}

guard CommandLine.arguments.count == 2 else { throw FixtureError.missingPath }
let fixture = try String(contentsOfFile: CommandLine.arguments[1], encoding: .ascii)
var count = 0
for (i, row) in fixture.split(whereSeparator: \.isNewline).enumerated() where !row.hasPrefix("#") {
    let fields = row.split(separator: "|", omittingEmptySubsequences: false)
    guard fields.count == 8 else { throw FixtureError.row(i + 1) }
    let key = try decode(fields[2]), nonce = try decode(fields[3])
    let aad = try decode(fields[5]), input = try decode(fields[6])
    let actual: [UInt8]?
    switch (fields[0], fields[1]) {
    case ("xchacha20", "xor"):
        guard let counter = UInt32(fields[4]), aad.isEmpty else { throw FixtureError.row(i + 1) }
        do {
            actual = try AbcXchacha20.xor(key: key, nonce: nonce, counter: counter, input: input)
        } catch AbcXchacha20.Failure.counterExhausted {
            actual = nil
        }
    case ("xchacha20-poly1305", "seal"):
        actual = try AbcXchacha20Poly1305.seal(key: key, nonce: nonce, aad: aad, plaintext: input)
    case ("xchacha20-poly1305", "open"):
        actual = try AbcXchacha20Poly1305.open(key: key, nonce: nonce, aad: aad, packet: input)
    default:
        throw FixtureError.row(i + 1)
    }
    let expected = try fields[7] == "!" ? nil : decode(fields[7])
    guard actual == expected else { throw FixtureError.row(i + 1) }
    count += 1
}
guard count > 0 else { throw FixtureError.empty }
print("passed \(count) vectors")
