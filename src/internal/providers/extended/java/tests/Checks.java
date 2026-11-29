import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import org.allbasket.abc.algorithms.*;

public final class Checks {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        String filter = args.length == 2 ? args[1] : "";
        int count = 0;
        int lineNumber = 0;
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            lineNumber++;
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] fields = line.split("\\|", -1);
            if (fields.length != 11) {
                throw new AssertionError("Malformed record at line " + lineNumber);
            }
            if (!filter.isEmpty() && !filter.equals(fields[0])) {
                continue;
            }
            byte[] actual = execute(fields);
            byte[] expected = fields[10].equals("!") ? null : HEX.parseHex(fields[10]);
            if (!Arrays.equals(actual, expected)) {
                throw new AssertionError("Unexpected result at line " + lineNumber + " for " + fields[0]);
            }
            count++;
        }
        if (count == 0) {
            throw new AssertionError("No matching conformance vectors");
        }
        boundaries();
        System.out.println(count);
    }

    private static byte[] execute(String[] fields) {
        String profile = fields[0];
        byte[] key = HEX.parseHex(fields[2]);
        byte[] input = HEX.parseHex(fields[3]);
        byte[] salt = HEX.parseHex(fields[4]);
        byte[] info = HEX.parseHex(fields[5]);
        byte[] nonce = HEX.parseHex(fields[6]);
        byte[] aad = HEX.parseHex(fields[7]);
        int iterations = number(fields[8]);
        int length = number(fields[9]);
        return switch (profile + ":" + fields[1]) {
            case "sha224:hash" -> Sha224.digest(input);
            case "sha384:hash" -> Sha384.digest(input);
            case "sha512-224:hash" -> Sha512_224.digest(input);
            case "sha512-256:hash" -> Sha512_256.digest(input);
            case "sha3-224:hash" -> Sha3_224.digest(input);
            case "sha3-384:hash" -> Sha3_384.digest(input);
            case "sha3-512:hash" -> Sha3_512.digest(input);
            case "blake2s:hash" -> Blake2s.digest(input);
            case "shake128:hash" -> Shake128.digest(input, length);
            case "hmac-sha384:mac" -> HmacSha384.authenticate(key, input);
            case "hmac-sha512:mac" -> HmacSha512.authenticate(key, input);
            case "hmac-sha3-256:mac" -> HmacSha3_256.authenticate(key, input);
            case "hmac-sha3-512:mac" -> HmacSha3_512.authenticate(key, input);
            case "hkdf-sha384:derive" -> HkdfSha384.derive(key, salt, info, length);
            case "hkdf-sha512:derive" -> HkdfSha512.derive(key, salt, info, length);
            case "pbkdf2-hmac-sha384:derive" -> Pbkdf2HmacSha384.derive(key, salt, iterations, length);
            case "pbkdf2-hmac-sha512:derive" -> Pbkdf2HmacSha512.derive(key, salt, iterations, length);
            case "aes128:encrypt" -> Aes128.encryptBlock(key, input);
            case "aes128:decrypt" -> Aes128.decryptBlock(key, input);
            case "aes192:encrypt" -> Aes192.encryptBlock(key, input);
            case "aes192:decrypt" -> Aes192.decryptBlock(key, input);
            case "aes128-gcm:seal" -> Aes128Gcm.seal(key, nonce, aad, input);
            case "aes128-gcm:open" -> Aes128Gcm.open(key, nonce, aad, input).orElse(null);
            default -> throw new AssertionError("Unsupported operation " + profile + ":" + fields[1]);
        };
    }

    private static int number(String value) {
        return value.isEmpty() ? 0 : Integer.parseInt(value);
    }

    private static void boundaries() {
        byte[] sent = new byte[0];
        checkInvalid(() -> Shake128.digest(sent, -1));
        checkInvalid(() -> HkdfSha384.derive(sent, sent, sent, 255 * 48 + 1));
        checkInvalid(() -> Pbkdf2HmacSha512.derive(sent, sent, 0, 1));
        checkInvalid(() -> Pbkdf2HmacSha512.derive(sent, sent, 1, Integer.MAX_VALUE / 8 + 1));
        checkInvalid(() -> Aes192.decryptBlock(new byte[16], new byte[16]));
        checkInvalid(() -> Aes128.encryptBlock(new byte[16], new byte[17]));
        checkInvalid(() -> Aes128Gcm.seal(new byte[16], new byte[11], sent, sent));
        if (Aes128Gcm.open(new byte[16], new byte[12], sent, new byte[15]).isPresent()) {
            throw new AssertionError("Truncated AES-GCM input was accepted");
        }
    }

    private static void checkInvalid(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Malformed input was accepted");
    }
}
