import java.nio.file.Path
import java.util.HexFormat
import kotlin.io.path.readLines
import org.allbasket.abc.extended.kotlin.ExtendedCrypto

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
    return when (fields[1]) {
        "hash" -> if (profile == "shake128") ExtendedCrypto.shake128(input, length) else ExtendedCrypto.digest(profile, input)
        "mac" -> ExtendedCrypto.authenticate(profile, key, input)
        "derive" -> if (profile.startsWith("hkdf")) ExtendedCrypto.hkdf(profile, key, salt, info, length)
                    else ExtendedCrypto.pbkdf2(profile, key, salt, iterations, length)
        "encrypt" -> ExtendedCrypto.encryptBlock(profile, key, input)
        "decrypt" -> ExtendedCrypto.decryptBlock(profile, key, input)
        "seal" -> ExtendedCrypto.seal(key, nonce, aad, input)
        "open" -> ExtendedCrypto.open(key, nonce, aad, input)
        else -> error("Unsupported operation ${fields[1]}")
    }
}

private fun number(value: String): Int = if (value.isEmpty()) 0 else value.toInt()

private fun boundaries() {
    val empty = ByteArray(0)
    checkInvalid { ExtendedCrypto.shake128(empty, -1) }
    checkInvalid { ExtendedCrypto.hkdf("hkdf-sha384", empty, empty, empty, 255 * 48 + 1) }
    checkInvalid { ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", empty, empty, 0, 1) }
    checkInvalid { ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", empty, empty, 1, Int.MAX_VALUE / 8 + 1) }
    checkInvalid { ExtendedCrypto.decryptBlock("aes192", ByteArray(16), ByteArray(16)) }
    checkInvalid { ExtendedCrypto.encryptBlock("aes128", ByteArray(16), ByteArray(17)) }
    checkInvalid { ExtendedCrypto.seal(ByteArray(16), ByteArray(11), empty, empty) }
    check(ExtendedCrypto.open(ByteArray(16), ByteArray(12), empty, ByteArray(15)) == null)
}

private fun checkInvalid(action: () -> Unit) {
    try {
        action()
    } catch (_: IllegalArgumentException) {
        return
    }
    error("Malformed input was accepted")
}
