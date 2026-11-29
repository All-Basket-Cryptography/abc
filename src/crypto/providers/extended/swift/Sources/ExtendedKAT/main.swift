import AbcExtendedCrypto
import Foundation

enum VectorError: Error {
    case format(Int)
    case operation(String)
    case mismatch(Int, String)
    case noVectors
}

func bytes(_ hex: Substring, line: Int) throws -> [UInt8] {
    guard hex.utf8.count.isMultiple(of: 2) else { throw VectorError.format(line) }
    let characters = Array(hex.utf8)
    func nibble(_ value: UInt8) throws -> UInt8 {
        switch value {
        case 48...57: return value - 48
        case 97...102: return value - 87
        default: throw VectorError.format(line)
        }
    }
    return try stride(from: 0, to: characters.count, by: 2).map { index in
        try (nibble(characters[index]) << 4) | nibble(characters[index + 1])
    }
}

func evaluate(_ profile: String, operation: Substring, key: [UInt8], input: [UInt8], salt: [UInt8],
              info: [UInt8], nonce: [UInt8], aad: [UInt8], rounds: Int, length: Int) throws -> [UInt8]? {
    switch operation {
    case "hash": return try ExtendedCrypto.digest(profile, input: input, length: profile == "shake128" ? length : nil)
    case "mac": return try ExtendedCrypto.authenticate(profile, key: key, input: input)
    case "derive":
        if profile.hasPrefix("hkdf-") {
            return try ExtendedCrypto.hkdf(profile, ikm: key, salt: salt, info: info, length: length)
        }
        return try ExtendedCrypto.pbkdf2(profile, password: key, salt: salt, iterations: rounds, length: length)
    case "encrypt", "decrypt": return try ExtendedCrypto.aesBlock(profile, key: key, block: input,
                                                                 decrypt: operation == "decrypt")
    case "seal" where profile == "aes128-gcm":
        return try ExtendedCrypto.seal(key: key, nonce: nonce, aad: aad, plaintext: input)
    case "open" where profile == "aes128-gcm":
        return try ExtendedCrypto.open(key: key, nonce: nonce, aad: aad, packet: input)
    default: throw VectorError.operation(String(operation))
    }
}

let arguments = CommandLine.arguments
guard arguments.count == 2 || arguments.count == 3 else {
    throw VectorError.noVectors
}
let raw = try String(contentsOfFile: arguments[1], encoding: .ascii)
var count = 0
for (index, vector) in raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
    if vector.isEmpty || vector.hasPrefix("#") { continue }
    let line = index + 1
    let fields = vector.split(separator: "|", omittingEmptySubsequences: false)
    guard fields.count == 11,
          let rounds = Int(fields[8].isEmpty ? "0" : fields[8]),
          let length = Int(fields[9].isEmpty ? "0" : fields[9]) else { throw VectorError.format(line) }
    if arguments.count == 3 && fields[0] != arguments[2] { continue }
    let actual = try evaluate(String(fields[0]), operation: fields[1], key: bytes(fields[2], line: line),
                              input: bytes(fields[3], line: line), salt: bytes(fields[4], line: line),
                              info: bytes(fields[5], line: line), nonce: bytes(fields[6], line: line),
                              aad: bytes(fields[7], line: line), rounds: rounds, length: length)
    let expected = fields[10] == "!" ? nil : try bytes(fields[10], line: line)
    guard actual == expected else { throw VectorError.mismatch(line, String(fields[0])) }
    count += 1
}
guard count > 0 else { throw VectorError.noVectors }
print("passed \(count) vectors; \(ExtendedCrypto.providerVersion)")
