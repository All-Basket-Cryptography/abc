import org.allbasket.abc.algorithms.*;

public final class Checks {
    public static void main(String[] args) throws Exception {
        Matrix.run(args, new Matrix.Operation[] {
            (key, input, context, factor, size) -> Sha1.digest(input),
            (key, input, context, factor, size) -> Sm3.digest(input),
            (key, input, context, factor, size) -> Ripemd160.digest(input),
            (key, input, context, factor, size) -> Keccak256.digest(input),
            (key, input, context, factor, size) -> HmacSha1.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSm3.authenticate(key, input),
            (key, input, context, factor, size) -> HmacRipemd160.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSha224.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSha512224.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSha512256.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSha3224.authenticate(key, input),
            (key, input, context, factor, size) -> HmacSha3384.authenticate(key, input),
            (key, input, context, factor, size) -> HotpSha1.generate(key, factor, size),
            (key, input, context, factor, size) -> TotpSha1.generate(key, factor, size),
            (key, input, context, factor, size) -> TotpSha256.generate(key, factor, size),
            (key, input, context, factor, size) -> TotpSha512.generate(key, factor, size),
            (key, input, context, factor, size) -> Pbkdf2HmacSha1.derive(key, input, (int) factor, size),
            (key, input, context, factor, size) -> HkdfSha3256.derive(key, input, context, size),
            (key, input, context, factor, size) -> HkdfSha3512.derive(key, input, context, size),
            (key, input, context, factor, size) -> HkdfSm3.derive(key, input, context, size),
        });
    }
}
