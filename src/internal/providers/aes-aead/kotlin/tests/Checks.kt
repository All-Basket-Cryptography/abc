import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.HexFormat
import kotlin.io.path.useLines
import org.allbasket.abc.algorithms.kotlin.Aes128Ccm
import org.allbasket.abc.algorithms.kotlin.Aes192Ccm
import org.allbasket.abc.algorithms.kotlin.Aes256Ccm
import org.allbasket.abc.algorithms.kotlin.Aes192Gcm
import org.allbasket.abc.aesaead.kotlin.AesAead
import org.allbasket.abc.aesaead.kotlin.AesAead.Profile

private val hex = HexFormat.of()

fun main(args: Array<String>) {
    val selected = args.getOrNull(1)?.let(Profile::fromId)
    val covered = mutableSetOf<Profile>()
    var vectors = 0
    Path.of(args[0]).useLines(StandardCharsets.US_ASCII) { lines ->
        lines.forEachIndexed { index, line ->
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            val fields = line.split('|')
            require(fields.size == 7) { "Invalid vector row ${index + 1}" }
            val profile = Profile.fromId(fields[0])
            if (selected != null && selected != profile) return@forEachIndexed
            val key = hex.parseHex(fields[2])
            val nonce = hex.parseHex(fields[3])
            val aad = hex.parseHex(fields[4])
            val input = hex.parseHex(fields[5])
            val matches = when (fields[1]) {
                "seal" -> seal(profile, key, nonce, aad, input).contentEquals(hex.parseHex(fields[6]))
                "open" -> {
                    val original = input.copyOf()
                    val plaintext = open(profile, key, nonce, aad, input)
                    original.contentEquals(input) && if (fields[6] == "!") {
                        plaintext == null
                    } else {
                        plaintext != null && plaintext.contentEquals(hex.parseHex(fields[6]))
                    }
                }
                else -> error("Unknown operation on row ${index + 1}")
            }
            check(matches) { "Mismatch for ${profile.id} on vector row ${index + 1}" }
            vectors++
            covered.add(profile)
        }
    }
    check(covered == (selected?.let(::setOf) ?: Profile.entries.toSet())) { "Incomplete profile coverage" }
    println("$vectors ${checkBoundaries()}")
}

private fun checkBoundaries(): Int {
    val nonce = ByteArray(AesAead.NONCE_BYTES)
    val empty = ByteArray(0)
    var checks = 0
    for (profile in Profile.entries) {
        val key = ByteArray(profile.keyBytes)
        check(open(profile, key, nonce, empty, ByteArray(AesAead.TAG_BYTES - 1)) == null) {
            "Accepted a truncated tag"
        }
        requireRejected { seal(profile, ByteArray(key.size - 1), nonce, empty, empty) }
        requireRejected { open(profile, key, ByteArray(nonce.size - 1), empty, empty) }
        checks += 3
    }
    val oversized = ByteArray(AesAead.MAX_CCM_PAYLOAD_BYTES + 1)
    requireRejected { seal(Profile.AES128_CCM, ByteArray(16), nonce, empty, oversized) }
    return checks + 1
}

private fun seal(profile: Profile, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray =
    when (profile) {
        Profile.AES128_CCM -> Aes128Ccm.seal(key, nonce, aad, input)
        Profile.AES192_CCM -> Aes192Ccm.seal(key, nonce, aad, input)
        Profile.AES256_CCM -> Aes256Ccm.seal(key, nonce, aad, input)
        Profile.AES192_GCM -> Aes192Gcm.seal(key, nonce, aad, input)
    }

private fun open(profile: Profile, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray? =
    when (profile) {
        Profile.AES128_CCM -> Aes128Ccm.open(key, nonce, aad, input)
        Profile.AES192_CCM -> Aes192Ccm.open(key, nonce, aad, input)
        Profile.AES256_CCM -> Aes256Ccm.open(key, nonce, aad, input)
        Profile.AES192_GCM -> Aes192Gcm.open(key, nonce, aad, input)
    }

private fun requireRejected(operation: () -> Unit) {
    try {
        operation()
    } catch (expected: IllegalArgumentException) {
        return
    }
    error("Accepted invalid parameters")
}
