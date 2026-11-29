import AbcSha224
import AbcSha384
import AbcSha512224
import AbcSha512256
import AbcSha3224
import AbcSha3384
import AbcSha3512
import AbcShake128
import AbcBlake2s
import AbcHmacSha384
import AbcHmacSha512
import AbcHmacSha3256
import AbcHmacSha3512
import AbcHkdfSha384
import AbcHkdfSha512
import AbcPbkdf2HmacSha384
import AbcPbkdf2HmacSha512
import AbcAes128
import AbcAes192
import AbcAes128Gcm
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
    switch (profile, operation) {
    case ("sha224", "hash"): return try AbcSha224.digest(input: input)
    case ("sha384", "hash"): return try AbcSha384.digest(input: input)
    case ("sha512-224", "hash"): return try AbcSha512224.digest(input: input)
    case ("sha512-256", "hash"): return try AbcSha512256.digest(input: input)
    case ("sha3-224", "hash"): return try AbcSha3224.digest(input: input)
    case ("sha3-384", "hash"): return try AbcSha3384.digest(input: input)
    case ("sha3-512", "hash"): return try AbcSha3512.digest(input: input)
    case ("shake128", "hash"): return try AbcShake128.digest(input: input, length: length)
    case ("blake2s", "hash"): return try AbcBlake2s.digest(input: input)
    case ("hmac-sha384", "mac"): return try AbcHmacSha384.authenticate(key: key, input: input)
    case ("hmac-sha512", "mac"): return try AbcHmacSha512.authenticate(key: key, input: input)
    case ("hmac-sha3-256", "mac"): return try AbcHmacSha3256.authenticate(key: key, input: input)
    case ("hmac-sha3-512", "mac"): return try AbcHmacSha3512.authenticate(key: key, input: input)
    case ("hkdf-sha384", "derive"): return try AbcHkdfSha384.derive(ikm: key, salt: salt, info: info, length: length)
    case ("hkdf-sha512", "derive"): return try AbcHkdfSha512.derive(ikm: key, salt: salt, info: info, length: length)
    case ("pbkdf2-hmac-sha384", "derive"): return try AbcPbkdf2HmacSha384.derive(password: key, salt: salt, iterations: rounds, length: length)
    case ("pbkdf2-hmac-sha512", "derive"): return try AbcPbkdf2HmacSha512.derive(password: key, salt: salt, iterations: rounds, length: length)
    case ("aes128", "encrypt"): return try AbcAes128.encrypt(key: key, block: input)
    case ("aes128", "decrypt"): return try AbcAes128.decrypt(key: key, block: input)
    case ("aes192", "encrypt"): return try AbcAes192.encrypt(key: key, block: input)
    case ("aes192", "decrypt"): return try AbcAes192.decrypt(key: key, block: input)
    case ("aes128-gcm", "seal"): return try AbcAes128Gcm.seal(key: key, nonce: nonce, aad: aad, plaintext: input)
    case ("aes128-gcm", "open"): return try AbcAes128Gcm.open(key: key, nonce: nonce, aad: aad, packet: input)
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
print("passed \(count) vectors")
