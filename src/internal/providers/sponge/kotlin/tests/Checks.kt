import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.HexFormat
import kotlin.io.path.useLines
import org.allbasket.abc.algorithms.kotlin.*

private val hex = HexFormat.of()
private val profiles = listOf(
    "cshake128",
    "cshake256",
    "kmac128",
    "kmac256",
    "kmacxof128",
    "kmacxof256",
    "tuplehash128",
    "tuplehash256",
    "tuplehashxof128",
    "tuplehashxof256",
    "parallelhash128",
    "parallelhash256",
    "parallelhashxof128",
    "parallelhashxof256",
    "turboshake128",
    "turboshake256",
    "kt128",
    "kt256",
    "ascon-hash256",
    "ascon-xof128",
)
@Volatile private var sink = 0

private data class Inputs(
    val message: ByteArray,
    val name: ByteArray,
    val custom: ByteArray,
    val key: ByteArray,
    val tuple: List<ByteArray>,
    val blockSize: Int,
    val domain: Int,
    val length: Int,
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
            val tuple = if (fields[5] == "-") emptyList() else fields[5].split(',').map(hex::parseHex)
            val inputs = Inputs(
                hex.parseHex(fields[1]), hex.parseHex(fields[2]), hex.parseHex(fields[3]),
                hex.parseHex(fields[4]), tuple, fields[6].toInt(), fields[7].toInt(), fields[8].toInt(),
            )
            val reject = fields[9] == "!"
            val actual = try {
                evaluate(fields[0], inputs)
            } catch (error: IllegalArgumentException) {
                if (!reject) throw error
                rejections++
                return@forEachIndexed
            }
            check(!reject && actual.contentEquals(hex.parseHex(fields[9]))) {
                "Sponge mismatch at line ${index + 1} for ${fields[0]}"
            }
            values++
        }
    }
    check(values > 0) { "No sponge vectors executed" }
    println("passed ${values + rejections} vectors ($values results, $rejections rejections)")
}

private fun evaluate(profile: String, row: Inputs): ByteArray = when (profile) {
    "cshake128" -> CShake128.digest(row.message, row.name, row.custom, row.length)
    "cshake256" -> CShake256.digest(row.message, row.name, row.custom, row.length)
    "kmac128" -> Kmac128.authenticate(row.key, row.message, row.custom, row.length)
    "kmac256" -> Kmac256.authenticate(row.key, row.message, row.custom, row.length)
    "kmacxof128" -> KmacXof128.authenticate(row.key, row.message, row.custom, row.length)
    "kmacxof256" -> KmacXof256.authenticate(row.key, row.message, row.custom, row.length)
    "tuplehash128" -> TupleHash128.digest(row.tuple, row.custom, row.length)
    "tuplehash256" -> TupleHash256.digest(row.tuple, row.custom, row.length)
    "tuplehashxof128" -> TupleHashXof128.digest(row.tuple, row.custom, row.length)
    "tuplehashxof256" -> TupleHashXof256.digest(row.tuple, row.custom, row.length)
    "parallelhash128" -> ParallelHash128.digest(row.message, row.blockSize, row.custom, row.length)
    "parallelhash256" -> ParallelHash256.digest(row.message, row.blockSize, row.custom, row.length)
    "parallelhashxof128" -> ParallelHashXof128.digest(row.message, row.blockSize, row.custom, row.length)
    "parallelhashxof256" -> ParallelHashXof256.digest(row.message, row.blockSize, row.custom, row.length)
    "turboshake128" -> TurboShake128.digest(row.message, row.domain, row.length)
    "turboshake256" -> TurboShake256.digest(row.message, row.domain, row.length)
    "kt128" -> Kt128.digest(row.message, row.custom, row.length)
    "kt256" -> Kt256.digest(row.message, row.custom, row.length)
    "ascon-hash256" -> AsconHash256.digest(row.message)
    "ascon-xof128" -> AsconXof128.digest(row.message, row.length)
    else -> error("Unknown sponge profile $profile")
}

private fun benchmark() {
    val custom = "ABC benchmark".encodeToByteArray()
    val key = ByteArray(32) { 0xa5.toByte() }
    println("profile,bytes,repetitions,ns_per_op")
    for (profile in profiles) {
        for (size in intArrayOf(64, 4096, 65536)) {
            val message = ByteArray(size) { (it % 251).toByte() }
            val row = Inputs(message, ByteArray(0), custom, key, listOf(message), 8192, 0x1f, 32)
            val repetitions = maxOf(16, minOf(2048, 1048576 / size))
            var checksum = 0
            repeat(minOf(repetitions, 64)) { checksum += evaluate(profile, row)[0] }
            val start = System.nanoTime()
            repeat(repetitions) { checksum += evaluate(profile, row)[0] }
            val elapsed = System.nanoTime() - start
            sink = checksum
            println("$profile,$size,$repetitions,${elapsed / repetitions}")
        }
    }
}
