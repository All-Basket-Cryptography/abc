import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import org.allbasket.abc.algorithms.kotlin.XChaCha20
import org.allbasket.abc.algorithms.kotlin.XChaCha20Poly1305

private val hex = HexFormat.of()
private const val RAW = "xchacha20"
private const val AEAD = "xchacha20-poly1305"

fun main(args: Array<String>) {
    val profiles = setOf(RAW, AEAD)
    val expectedProfiles = if (args.size == 2) setOf(args[1]) else profiles
    val covered = mutableSetOf<String>()
    var vectors = 0
    Files.readAllLines(Path.of(args[0]), StandardCharsets.US_ASCII).forEachIndexed { index, line ->
        if (line.isEmpty() || line.startsWith('#')) return@forEachIndexed
        val row = index + 1
        val fields = line.split('|')
        require(fields.size == 8 && fields[0] in profiles) { "Invalid fixture row $row" }
        if (fields[0] !in expectedProfiles) return@forEachIndexed
        verify(fields, row)
        covered.add(fields[0])
        vectors++
    }
    check(covered == expectedProfiles) { "Incomplete fixture coverage" }
    println("$vectors ${boundaries()}")
}

private fun verify(fields: List<String>, row: Int) {
    val key = hex.parseHex(fields[2])
    val nonce = hex.parseHex(fields[3])
    val aad = hex.parseHex(fields[5])
    val input = hex.parseHex(fields[6])
    val original = input.copyOf()
    val rejected = fields[7] == "!"
    val expected = if (rejected) null else hex.parseHex(fields[7])
    val actual = when {
        fields[0] == RAW && fields[1] == "xor" && aad.isEmpty() -> {
            val counter = fields[4].toUInt()
            if (rejected) {
                requireRejected { XChaCha20.xor(key, nonce, counter, input) }
                null
            } else {
                val result = XChaCha20.xor(key, nonce, counter, input)
                check(XChaCha20.xor(key, nonce, counter, result).contentEquals(original)) {
                    "XOR involution failed on row $row"
                }
                result
            }
        }
        fields[0] == AEAD && fields[4].isEmpty() -> when (fields[1]) {
            "seal" -> XChaCha20Poly1305.seal(key, nonce, aad, input)
            "open" -> XChaCha20Poly1305.open(key, nonce, aad, input)
            else -> error("Invalid AEAD operation on row $row")
        }
        else -> error("Invalid operation on row $row")
    }
    check(actual.contentEquals(expected) && actual !== input && input.contentEquals(original)) {
        "Unexpected result or mutated input on row $row"
    }
}

private fun boundaries(): Int {
    val key = ByteArray(32)
    val nonce = ByteArray(24)
    val empty = ByteArray(0)
    requireRejected { XChaCha20.xor(ByteArray(31), nonce, 0u, empty) }
    requireRejected { XChaCha20.xor(key, ByteArray(23), 0u, empty) }
    requireRejected { XChaCha20Poly1305.seal(ByteArray(31), nonce, empty, empty) }
    requireRejected { XChaCha20Poly1305.open(key, ByteArray(23), empty, empty) }
    check(XChaCha20Poly1305.open(key, nonce, empty, ByteArray(15)) == null) { "Accepted an incomplete tag" }
    return 5
}

private fun requireRejected(operation: () -> Unit) {
    try {
        operation()
    } catch (_: IllegalArgumentException) {
        return
    }
    error("Accepted invalid parameters")
}
