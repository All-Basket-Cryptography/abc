import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.HexFormat
import kotlin.io.path.useLines
import org.allbasket.abc.algorithms.kotlin.*

private val hex = HexFormat.of()
private val profiles = listOf(
    "kbkdf-ctr-hmac-sha256",
    "kbkdf-ctr-hmac-sha384",
    "kbkdf-ctr-hmac-sha512",
    "kbkdf-ctr-hmac-sha3-256",
    "onestep-sha256",
    "onestep-sha384",
    "onestep-sha512",
    "onestep-sha3-256",
    "onestep-hmac-sha256",
    "onestep-hmac-sha384",
    "onestep-hmac-sha512",
    "onestep-hmac-sha3-256",
    "x963kdf-sha256",
    "x963kdf-sha384",
    "x963kdf-sha512",
    "x963kdf-sha3-256",
    "tls13-expand-label-sha256",
    "tls13-expand-label-sha384",
    "kbkdf-kmac128",
    "kbkdf-kmac256",
)
@Volatile private var sink = 0

private data class Inputs(
    val secret: ByteArray, val info: ByteArray, val salt: ByteArray, val label: ByteArray, val length: Int,
)

fun main(args: Array<String>) {
    if (args.single() == "--benchmark") {
        benchmark()
        return
    }
    var values = 0
    var rejections = 0
    Path.of(args[0]).useLines(StandardCharsets.US_ASCII) { lines ->
        lines.forEachIndexed { index, row ->
            if (row.isEmpty() || row.startsWith("#")) return@forEachIndexed
            val fields = row.split('|')
            val inputs = Inputs(
                hex.parseHex(fields[1]), hex.parseHex(fields[2]), hex.parseHex(fields[3]),
                hex.parseHex(fields[4]), fields[5].toInt(),
            )
            val reject = fields[6] == "!"
            val actual = try {
                evaluate(fields[0], inputs)
            } catch (error: IllegalArgumentException) {
                if (!reject) throw error
                rejections++
                return@forEachIndexed
            }
            check(!reject && actual.contentEquals(hex.parseHex(fields[6]))) {
                "KDF mismatch at line ${index + 1} for ${fields[0]}"
            }
            values++
        }
    }
    check(values > 0) { "No KDF known answers executed" }
    println("passed ${values + rejections} vectors ($values results, $rejections rejections)")
}

private fun evaluate(profile: String, row: Inputs): ByteArray = when (profile) {
    "kbkdf-ctr-hmac-sha256" -> KbkdfCtrHmacSha256.derive(row.secret, row.info, row.length)
    "kbkdf-ctr-hmac-sha384" -> KbkdfCtrHmacSha384.derive(row.secret, row.info, row.length)
    "kbkdf-ctr-hmac-sha512" -> KbkdfCtrHmacSha512.derive(row.secret, row.info, row.length)
    "kbkdf-ctr-hmac-sha3-256" -> KbkdfCtrHmacSha3_256.derive(row.secret, row.info, row.length)
    "onestep-sha256" -> OneStepSha256.derive(row.secret, row.info, row.length)
    "onestep-sha384" -> OneStepSha384.derive(row.secret, row.info, row.length)
    "onestep-sha512" -> OneStepSha512.derive(row.secret, row.info, row.length)
    "onestep-sha3-256" -> OneStepSha3_256.derive(row.secret, row.info, row.length)
    "onestep-hmac-sha256" -> OneStepHmacSha256.derive(row.secret, row.info, row.salt, row.length)
    "onestep-hmac-sha384" -> OneStepHmacSha384.derive(row.secret, row.info, row.salt, row.length)
    "onestep-hmac-sha512" -> OneStepHmacSha512.derive(row.secret, row.info, row.salt, row.length)
    "onestep-hmac-sha3-256" -> OneStepHmacSha3_256.derive(row.secret, row.info, row.salt, row.length)
    "x963kdf-sha256" -> X963KdfSha256.derive(row.secret, row.info, row.length)
    "x963kdf-sha384" -> X963KdfSha384.derive(row.secret, row.info, row.length)
    "x963kdf-sha512" -> X963KdfSha512.derive(row.secret, row.info, row.length)
    "x963kdf-sha3-256" -> X963KdfSha3_256.derive(row.secret, row.info, row.length)
    "tls13-expand-label-sha256" -> Tls13ExpandLabelSha256.derive(row.secret, row.label, row.info, row.length)
    "tls13-expand-label-sha384" -> Tls13ExpandLabelSha384.derive(row.secret, row.label, row.info, row.length)
    "kbkdf-kmac128" -> KbkdfKmac128.derive(row.secret, row.label, row.info, row.length)
    "kbkdf-kmac256" -> KbkdfKmac256.derive(row.secret, row.label, row.info, row.length)
    else -> error("Unknown KDF profile $profile")
}

private fun benchmark() {
    val info = "ABC benchmark context".encodeToByteArray()
    val label = "ABC benchmark".encodeToByteArray()
    val salt = ByteArray(32) { 0xa5.toByte() }
    println("profile,bytes,repetitions,ns_per_op")
    for (profile in profiles) {
        val secret = ByteArray(if (profile == "tls13-expand-label-sha384") 48 else 32) { it.toByte() }
        for (size in intArrayOf(32, 64, 1024)) {
            val row = Inputs(secret, info, salt, label, size)
            val repetitions = if (size == 1024) 512 else 2048
            var checksum = 0
            repeat(128) { checksum += evaluate(profile, row)[0] }
            val start = System.nanoTime()
            repeat(repetitions) { checksum += evaluate(profile, row)[0] }
            val elapsed = System.nanoTime() - start
            sink = checksum
            println("$profile,$size,$repetitions,${elapsed / repetitions}")
        }
    }
}
