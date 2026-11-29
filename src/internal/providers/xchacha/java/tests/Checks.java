import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import org.allbasket.abc.algorithms.XChaCha20;
import org.allbasket.abc.algorithms.XChaCha20Poly1305;

public final class Checks {
    private static final HexFormat HEX = HexFormat.of();
    private static final String RAW = "xchacha20";
    private static final String AEAD = "xchacha20-poly1305";

    public static void main(String[] args) throws Exception {
        Set<String> expectedProfiles = args.length == 2 ? Set.of(args[1]) : Set.of(RAW, AEAD);
        Set<String> covered = new HashSet<>();
        int vectors = 0;
        int lineNumber = 0;
        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.US_ASCII)) {
            lineNumber++;
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] fields = line.split("\\|", -1);
            if (fields.length != 8 || !Set.of(RAW, AEAD).contains(fields[0])) {
                throw new IllegalArgumentException("Invalid fixture row " + lineNumber);
            }
            if (!expectedProfiles.contains(fields[0])) {
                continue;
            }
            verify(fields, lineNumber);
            covered.add(fields[0]);
            vectors++;
        }
        if (!covered.equals(expectedProfiles)) {
            throw new AssertionError("Incomplete fixture coverage");
        }
        System.out.println(vectors + " " + boundaries());
    }

    private static void verify(String[] fields, int row) {
        byte[] key = HEX.parseHex(fields[2]);
        byte[] nonce = HEX.parseHex(fields[3]);
        byte[] aad = HEX.parseHex(fields[5]);
        byte[] input = HEX.parseHex(fields[6]);
        byte[] original = input.clone();
        boolean rejected = fields[7].equals("!");
        byte[] expected = rejected ? null : HEX.parseHex(fields[7]);
        byte[] actual;
        if (fields[0].equals(RAW) && fields[1].equals("xor") && aad.length == 0) {
            long counter = Long.parseLong(fields[4]);
            if (rejected) {
                requireRejected(() -> XChaCha20.xor(key, nonce, counter, input));
                actual = null;
            } else {
                actual = XChaCha20.xor(key, nonce, counter, input);
                if (!Arrays.equals(XChaCha20.xor(key, nonce, counter, actual), original)) {
                    throw new AssertionError("XOR involution failed on row " + row);
                }
            }
        } else if (fields[0].equals(AEAD) && fields[4].isEmpty()) {
            actual = switch (fields[1]) {
                case "seal" -> XChaCha20Poly1305.seal(key, nonce, aad, input);
                case "open" -> XChaCha20Poly1305.open(key, nonce, aad, input);
                default -> throw new IllegalArgumentException("Invalid AEAD operation on row " + row);
            };
        } else {
            throw new IllegalArgumentException("Invalid operation on row " + row);
        }
        if (!Arrays.equals(actual, expected) || actual == input || !Arrays.equals(input, original)) {
            throw new AssertionError("Unexpected result or mutated input on row " + row);
        }
    }

    private static int boundaries() {
        byte[] key = new byte[32];
        byte[] nonce = new byte[24];
        byte[] empty = new byte[0];
        requireRejected(() -> XChaCha20.xor(key, nonce, -1, empty));
        requireRejected(() -> XChaCha20.xor(key, nonce, 1L << 32, empty));
        requireRejected(() -> XChaCha20.xor(new byte[31], nonce, 0, empty));
        requireRejected(() -> XChaCha20.xor(key, new byte[23], 0, empty));
        requireRejected(() -> XChaCha20Poly1305.seal(new byte[31], nonce, empty, empty));
        requireRejected(() -> XChaCha20Poly1305.open(key, new byte[23], empty, empty));
        if (XChaCha20Poly1305.open(key, nonce, empty, new byte[15]) != null) {
            throw new AssertionError("Accepted an incomplete tag");
        }
        return 7;
    }

    private static void requireRejected(Runnable operation) {
        try {
            operation.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Accepted invalid parameters");
    }
}
