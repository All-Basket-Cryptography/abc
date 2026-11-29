import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import org.allbasket.abc.extended.ExtendedCrypto;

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
        return switch (fields[1]) {
            case "hash" -> profile.equals("shake128")
                ? ExtendedCrypto.shake128(input, length) : ExtendedCrypto.digest(profile, input);
            case "mac" -> ExtendedCrypto.authenticate(profile, key, input);
            case "derive" -> profile.startsWith("hkdf")
                ? ExtendedCrypto.hkdf(profile, key, salt, info, length)
                : ExtendedCrypto.pbkdf2(profile, key, salt, iterations, length);
            case "encrypt" -> ExtendedCrypto.encryptBlock(profile, key, input);
            case "decrypt" -> ExtendedCrypto.decryptBlock(profile, key, input);
            case "seal" -> ExtendedCrypto.seal(key, nonce, aad, input);
            case "open" -> ExtendedCrypto.open(key, nonce, aad, input).orElse(null);
            default -> throw new AssertionError("Unsupported operation " + fields[1]);
        };
    }

    private static int number(String value) {
        return value.isEmpty() ? 0 : Integer.parseInt(value);
    }

    private static void boundaries() {
        byte[] sent = new byte[0];
        checkInvalid(() -> ExtendedCrypto.shake128(sent, -1));
        checkInvalid(() -> ExtendedCrypto.hkdf("hkdf-sha384", sent, sent, sent, 255 * 48 + 1));
        checkInvalid(() -> ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", sent, sent, 0, 1));
        checkInvalid(() -> ExtendedCrypto.pbkdf2("pbkdf2-hmac-sha512", sent, sent, 1, Integer.MAX_VALUE / 8 + 1));
        checkInvalid(() -> ExtendedCrypto.decryptBlock("aes192", new byte[16], new byte[16]));
        checkInvalid(() -> ExtendedCrypto.encryptBlock("aes128", new byte[16], new byte[17]));
        checkInvalid(() -> ExtendedCrypto.seal(new byte[16], new byte[11], sent, sent));
        if (ExtendedCrypto.open(new byte[16], new byte[12], sent, new byte[15]).isPresent()) {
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
