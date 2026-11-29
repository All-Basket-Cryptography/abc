import java.nio.file.Path
import java.util.HexFormat
import kotlin.io.path.readLines
import org.allbasket.abc.algorithms.kotlin.*

private val hex = HexFormat.of()

fun main(args: Array<String>) {
    val filter = args.getOrNull(1).orEmpty()
    var count = 0
    Path.of(args[0]).readLines().forEachIndexed { i, line ->
        if (line.isBlank() || line.startsWith('#')) return@forEachIndexed
        val fields = line.split('|')
        check(fields.size == 11) { "Malformed record at line ${i + 1}" }
        if (filter.isNotEmpty() && fields[0] != filter) return@forEachIndexed
        val expected = if (fields[10] == "!") null else hex.parseHex(fields[10])
        check(execute(fields).contentEquals(expected)) { "Unexpected result at line ${i + 1} for ${fields[0]}" }
        count++
    }
    check(count > 0) { "No matching conformance vectors" }
    boundaries()
    println(count)
}

private fun execute(fields: List<String>): ByteArray? {
    val profile = fields[0]
    val key = hex.parseHex(fields[2])
    val input = hex.parseHex(fields[3])
    val salt = hex.parseHex(fields[4])
    val info = hex.parseHex(fields[5])
    val nonce = hex.parseHex(fields[6])
    val aad = hex.parseHex(fields[7])
    val iterations = number(fields[8])
    val length = number(fields[9])
    return when (profile to fields[1]) {
        ("sha224" to "hash") -> Sha224.digest(input)
        ("sha384" to "hash") -> Sha384.digest(input)
        ("sha512-224" to "hash") -> Sha512_224.digest(input)
        ("sha512-256" to "hash") -> Sha512_256.digest(input)
        ("sha3-224" to "hash") -> Sha3_224.digest(input)
        ("sha3-384" to "hash") -> Sha3_384.digest(input)
        ("sha3-512" to "hash") -> Sha3_512.digest(input)
        ("blake2s" to "hash") -> Blake2s.digest(input)
        ("shake128" to "hash") -> Shake128.digest(input, length)
        ("hmac-sha384" to "mac") -> HmacSha384.authenticate(key, input)
        ("hmac-sha512" to "mac") -> HmacSha512.authenticate(key, input)
        ("hmac-sha3-256" to "mac") -> HmacSha3_256.authenticate(key, input)
        ("hmac-sha3-512" to "mac") -> HmacSha3_512.authenticate(key, input)
        ("hkdf-sha384" to "derive") -> HkdfSha384.derive(key, salt, info, length)
        ("hkdf-sha512" to "derive") -> HkdfSha512.derive(key, salt, info, length)
        ("pbkdf2-hmac-sha384" to "derive") -> Pbkdf2HmacSha384.derive(key, salt, iterations, length)
        ("pbkdf2-hmac-sha512" to "derive") -> Pbkdf2HmacSha512.derive(key, salt, iterations, length)
        ("aes128" to "encrypt") -> Aes128.encryptBlock(key, input)
        ("aes128" to "decrypt") -> Aes128.decryptBlock(key, input)
        ("aes192" to "encrypt") -> Aes192.encryptBlock(key, input)
        ("aes192" to "decrypt") -> Aes192.decryptBlock(key, input)
        ("aes128-gcm" to "seal") -> Aes128Gcm.seal(key, nonce, aad, input)
        ("aes128-gcm" to "open") -> Aes128Gcm.open(key, nonce, aad, input)
        else -> error("Unsupported operation $profile:${fields[1]}")
    }
}

private fun number(value: String): Int = if (value.isEmpty()) 0 else value.toInt()

private fun boundaries() {
    val empty = ByteArray(0)
    checkInvalid { Shake128.digest(empty, -1) }
    checkInvalid { HkdfSha384.derive(empty, empty, empty, 255 * 48 + 1) }
    checkInvalid { Pbkdf2HmacSha512.derive(empty, empty, 0, 1) }
    checkInvalid { Pbkdf2HmacSha512.derive(empty, empty, 1, Int.MAX_VALUE / 8 + 1) }
    checkInvalid { Aes192.decryptBlock(ByteArray(16), ByteArray(16)) }
    checkInvalid { Aes128.encryptBlock(ByteArray(16), ByteArray(17)) }
    checkInvalid { Aes128Gcm.seal(ByteArray(16), ByteArray(11), empty, empty) }
    check(Aes128Gcm.open(ByteArray(16), ByteArray(12), empty, ByteArray(15)) == null)
}

private fun checkInvalid(action: () -> Unit) {
    try {
        action()
    } catch (_: IllegalArgumentException) {
        return
    }
    error("Malformed input was accepted")
}
