import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Optional;
import org.allbasket.abc.algorithms.Aes128Ccm;
import org.allbasket.abc.algorithms.Aes192Ccm;
import org.allbasket.abc.algorithms.Aes256Ccm;
import org.allbasket.abc.algorithms.Aes192Gcm;
import org.allbasket.abc.aesaead.AesAead;
import org.allbasket.abc.aesaead.AesAead.Profile;

public final class Checks {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        Profile selected = args.length == 2 ? Profile.fromId(args[1]) : null;
        EnumSet<Profile> covered = EnumSet.noneOf(Profile.class);
        int vectors = 0;
        int lineNumber = 0;
        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.US_ASCII)) {
            lineNumber++;
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] fields = line.split("\\|", -1);
            if (fields.length != 7) {
                throw new IllegalArgumentException("Invalid vector row " + lineNumber);
            }
            Profile profile = Profile.fromId(fields[0]);
            if (selected != null && selected != profile) {
                continue;
            }
            byte[] key = HEX.parseHex(fields[2]);
            byte[] nonce = HEX.parseHex(fields[3]);
            byte[] aad = HEX.parseHex(fields[4]);
            byte[] input = HEX.parseHex(fields[5]);
            boolean matches;
            switch (fields[1]) {
                case "seal" -> matches = Arrays.equals(seal(profile, key, nonce, aad, input),
                                                         HEX.parseHex(fields[6]));
                case "open" -> {
                    byte[] original = input.clone();
                    Optional<byte[]> plaintext = open(profile, key, nonce, aad, input);
                    matches = Arrays.equals(original, input) && (fields[6].equals("!")
                            ? plaintext.isEmpty()
                            : plaintext.isPresent() && Arrays.equals(plaintext.get(), HEX.parseHex(fields[6])));
                }
                default -> throw new IllegalArgumentException("Unknown operation on row " + lineNumber);
            }
            if (!matches) {
                throw new AssertionError("Mismatch for " + profile.id() + " on vector row " + lineNumber);
            }
            vectors++;
            covered.add(profile);
        }
        EnumSet<Profile> expected = selected == null ? EnumSet.allOf(Profile.class) : EnumSet.of(selected);
        if (!covered.equals(expected)) {
            throw new AssertionError("Incomplete profile coverage");
        }
        System.out.println(vectors + " " + checkBoundaries());
    }

    private static int checkBoundaries() throws GeneralSecurityException {
        byte[] nonce = new byte[AesAead.NONCE_BYTES];
        byte[] empty = new byte[0];
        int checks = 0;
        for (Profile profile : Profile.values()) {
            byte[] key = new byte[profile.keyBytes()];
            if (open(profile, key, nonce, empty, new byte[AesAead.TAG_BYTES - 1]).isPresent()) {
                throw new AssertionError("Accepted a truncated tag");
            }
            requireRejected(() -> seal(profile, new byte[key.length - 1], nonce, empty, empty));
            requireRejected(() -> open(profile, key, new byte[nonce.length - 1], empty, empty));
            checks += 3;
        }
        byte[] oversized = new byte[AesAead.MAX_CCM_PAYLOAD_BYTES + 1];
        requireRejected(() -> seal(Profile.AES128_CCM, new byte[16], nonce, empty, oversized));
        return checks + 1;
    }

    private static byte[] seal(
        Profile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input
    ) throws GeneralSecurityException {
        return switch (profile) {
            case AES128_CCM -> Aes128Ccm.seal(key, nonce, aad, input);
            case AES192_CCM -> Aes192Ccm.seal(key, nonce, aad, input);
            case AES256_CCM -> Aes256Ccm.seal(key, nonce, aad, input);
            case AES192_GCM -> Aes192Gcm.seal(key, nonce, aad, input);
        };
    }

    private static Optional<byte[]> open(
        Profile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input
    ) throws GeneralSecurityException {
        return switch (profile) {
            case AES128_CCM -> Aes128Ccm.open(key, nonce, aad, input);
            case AES192_CCM -> Aes192Ccm.open(key, nonce, aad, input);
            case AES256_CCM -> Aes256Ccm.open(key, nonce, aad, input);
            case AES192_GCM -> Aes192Gcm.open(key, nonce, aad, input);
        };
    }

    @FunctionalInterface
    private interface Invocation {
        void call() throws GeneralSecurityException;
    }

    private static void requireRejected(Invocation operation) throws GeneralSecurityException {
        try {
            operation.call();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Accepted invalid parameters");
    }
}
