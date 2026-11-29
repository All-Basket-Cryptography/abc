import org.allbasket.abc.algorithms.kotlin.*

fun main(args: Array<String>) {
    Matrix.run(args, arrayOf(
        Matrix.Operation { _, input, _, _, _ -> Sha1.digest(input) },
        Matrix.Operation { _, input, _, _, _ -> Sm3.digest(input) },
        Matrix.Operation { _, input, _, _, _ -> Ripemd160.digest(input) },
        Matrix.Operation { _, input, _, _, _ -> Keccak256.digest(input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha1.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSm3.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacRipemd160.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha224.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha512224.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha512256.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha3224.authenticate(key, input) },
        Matrix.Operation { key, input, _, _, _ -> HmacSha3384.authenticate(key, input) },
        Matrix.Operation { key, _, _, factor, size -> HotpSha1.generate(key, factor, size) },
        Matrix.Operation { key, _, _, factor, size -> TotpSha1.generate(key, factor, size) },
        Matrix.Operation { key, _, _, factor, size -> TotpSha256.generate(key, factor, size) },
        Matrix.Operation { key, _, _, factor, size -> TotpSha512.generate(key, factor, size) },
        Matrix.Operation { key, input, _, factor, size -> Pbkdf2HmacSha1.derive(key, input, factor.toInt(), size) },
        Matrix.Operation { key, input, context, _, size -> HkdfSha3256.derive(key, input, context, size) },
        Matrix.Operation { key, input, context, _, size -> HkdfSha3512.derive(key, input, context, size) },
        Matrix.Operation { key, input, context, _, size -> HkdfSm3.derive(key, input, context, size) },
    ))
}
