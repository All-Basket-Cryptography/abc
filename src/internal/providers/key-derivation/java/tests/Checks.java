import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import org.allbasket.abc.algorithms.*;

public final class Checks {
    private static final HexFormat HEX = HexFormat.of();
    private static final String[] PROFILES = {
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
    };
    private static volatile int sink;

    private record Inputs(byte[] secret, byte[] info, byte[] salt, byte[] label, int length) {}

    public static void main(String[] args) throws Exception {
        if (args[0].equals("--benchmark")) {
            benchmark();
            return;
        }
        int line = 0;
        int values = 0;
        int rejections = 0;
        for (String row : Files.readAllLines(Path.of(args[0]), StandardCharsets.US_ASCII)) {
            line++;
            if (row.isEmpty() || row.startsWith("#")) {
                continue;
            }
            String[] fields = row.split("\\|", -1);
            Inputs inputs = new Inputs(HEX.parseHex(fields[1]), HEX.parseHex(fields[2]), HEX.parseHex(fields[3]),
                HEX.parseHex(fields[4]), Integer.parseInt(fields[5]));
            boolean reject = fields[6].equals("!");
            byte[] actual;
            try {
                actual = evaluate(fields[0], inputs);
            } catch (IllegalArgumentException error) {
                if (!reject) {
                    throw error;
                }
                rejections++;
                continue;
            }
            if (reject || !Arrays.equals(actual, HEX.parseHex(fields[6]))) {
                throw new AssertionError("KDF mismatch at line " + line + " for " + fields[0]);
            }
            values++;
        }
        if (values == 0) {
            throw new AssertionError("No KDF known answers executed");
        }
        System.out.printf("passed %d vectors (%d results, %d rejections)%n", values + rejections, values, rejections);
    }

    private static byte[] evaluate(String profile, Inputs row) {
        return switch (profile) {
            case "kbkdf-ctr-hmac-sha256" -> KbkdfCtrHmacSha256.derive(row.secret, row.info, row.length);
            case "kbkdf-ctr-hmac-sha384" -> KbkdfCtrHmacSha384.derive(row.secret, row.info, row.length);
            case "kbkdf-ctr-hmac-sha512" -> KbkdfCtrHmacSha512.derive(row.secret, row.info, row.length);
            case "kbkdf-ctr-hmac-sha3-256" -> KbkdfCtrHmacSha3_256.derive(row.secret, row.info, row.length);
            case "onestep-sha256" -> OneStepSha256.derive(row.secret, row.info, row.length);
            case "onestep-sha384" -> OneStepSha384.derive(row.secret, row.info, row.length);
            case "onestep-sha512" -> OneStepSha512.derive(row.secret, row.info, row.length);
            case "onestep-sha3-256" -> OneStepSha3_256.derive(row.secret, row.info, row.length);
            case "onestep-hmac-sha256" -> OneStepHmacSha256.derive(row.secret, row.info, row.salt, row.length);
            case "onestep-hmac-sha384" -> OneStepHmacSha384.derive(row.secret, row.info, row.salt, row.length);
            case "onestep-hmac-sha512" -> OneStepHmacSha512.derive(row.secret, row.info, row.salt, row.length);
            case "onestep-hmac-sha3-256" -> OneStepHmacSha3_256.derive(row.secret, row.info, row.salt, row.length);
            case "x963kdf-sha256" -> X963KdfSha256.derive(row.secret, row.info, row.length);
            case "x963kdf-sha384" -> X963KdfSha384.derive(row.secret, row.info, row.length);
            case "x963kdf-sha512" -> X963KdfSha512.derive(row.secret, row.info, row.length);
            case "x963kdf-sha3-256" -> X963KdfSha3_256.derive(row.secret, row.info, row.length);
            case "tls13-expand-label-sha256" -> Tls13ExpandLabelSha256.derive(row.secret, row.label, row.info, row.length);
            case "tls13-expand-label-sha384" -> Tls13ExpandLabelSha384.derive(row.secret, row.label, row.info, row.length);
            case "kbkdf-kmac128" -> KbkdfKmac128.derive(row.secret, row.label, row.info, row.length);
            case "kbkdf-kmac256" -> KbkdfKmac256.derive(row.secret, row.label, row.info, row.length);
            default -> throw new AssertionError("Unknown KDF profile " + profile);
        };
    }

    private static void benchmark() {
        byte[] info = "ABC benchmark context".getBytes(StandardCharsets.US_ASCII);
        byte[] label = "ABC benchmark".getBytes(StandardCharsets.US_ASCII);
        byte[] salt = new byte[32];
        Arrays.fill(salt, (byte) 0xa5);
        System.out.println("profile,bytes,repetitions,ns_per_op");
        for (String profile : PROFILES) {
            byte[] secret = new byte[profile.equals("tls13-expand-label-sha384") ? 48 : 32];
            for (int i = 0; i < secret.length; i++) {
                secret[i] = (byte) i;
            }
            for (int size : new int[] {32, 64, 1024}) {
                Inputs row = new Inputs(secret, info, salt, label, size);
                int repetitions = size == 1024 ? 512 : 2048;
                int checksum = 0;
                for (int i = 0; i < 128; i++) {
                    checksum += evaluate(profile, row)[0];
                }
                long start = System.nanoTime();
                for (int i = 0; i < repetitions; i++) {
                    checksum += evaluate(profile, row)[0];
                }
                long elapsed = System.nanoTime() - start;
                sink = checksum;
                System.out.printf("%s,%d,%d,%d%n", profile, size, repetitions, elapsed / repetitions);
            }
        }
    }
}
