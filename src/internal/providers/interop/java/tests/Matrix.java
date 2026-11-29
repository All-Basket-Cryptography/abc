import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;

public final class Matrix {
    private static final byte[] EMPTY = new byte[0];
    private static final String[] NAMES = {
        "sha1",
        "sm3",
        "ripemd160",
        "keccak-256",
        "hmac-sha1",
        "hmac-sm3",
        "hmac-ripemd160",
        "hmac-sha224",
        "hmac-sha512-224",
        "hmac-sha512-256",
        "hmac-sha3-224",
        "hmac-sha3-384",
        "hotp-sha1",
        "totp-sha1",
        "totp-sha256",
        "totp-sha512",
        "pbkdf2-hmac-sha1",
        "hkdf-sha3-256",
        "hkdf-sha3-512",
        "hkdf-sm3",
    };

    @FunctionalInterface
    public interface Operation {
        byte[] apply(byte[] key, byte[] input, byte[] context, long factor, int size);
    }

    private static volatile int sink;

    public static void run(String[] args, Operation[] operations) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Supply a vector file or --bench");
        if (args[0].equals("--bench")) {
            benchmark(operations);
            return;
        }

        var hex = HexFormat.of();
        int[] totals = new int[NAMES.length];
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] columns = line.split("\\|", -1);
            if (columns.length != 7) throw new IllegalArgumentException("Expected seven vector fields");
            int index = Integer.parseInt(columns[0]) - 1;
            byte[] key = hex.parseHex(columns[1]);
            byte[] input = hex.parseHex(columns[2]);
            byte[] context = hex.parseHex(columns[3]);
            long factor = Long.parseUnsignedLong(columns[4]);
            int size = Integer.parseInt(columns[5]);
            byte[] result = operations[index].apply(key, input, context, factor, size);
            equal(result, hex.parseHex(columns[6]), NAMES[index] + " known answer");
            equal(key, hex.parseHex(columns[1]), NAMES[index] + " preserves key");
            equal(input, hex.parseHex(columns[2]), NAMES[index] + " preserves input");
            equal(context, hex.parseHex(columns[3]), NAMES[index] + " preserves context");
            ++totals[index];
        }
        for (int index = 0; index < NAMES.length; ++index) {
            require(totals[index] != 0, "Missing vectors for " + NAMES[index]);
            boundaries(index, operations[index]);
        }
        System.out.printf("Interop passed %d vectors and profile boundaries across 20 public SDKs%n",
            Arrays.stream(totals).sum());
    }

    private static void boundaries(int index, Operation run) {
        if (index >= 12 && index <= 15) {
            byte[] key = pattern(20);
            byte[] six = run.apply(key, EMPTY, EMPTY, 0, 6);
            byte[] eight = run.apply(key, EMPTY, EMPTY, 0, 8);
            equal(six, Arrays.copyOfRange(eight, 2, 8), "OTP decimal width");
            for (byte digit : eight) require(digit >= '0' && digit <= '9', "OTP is ASCII decimal");
            rejects(() -> run.apply(pattern(15), EMPTY, EMPTY, 0, 6));
            rejects(() -> run.apply(key, EMPTY, EMPTY, 0, 5));
            rejects(() -> run.apply(key, EMPTY, EMPTY, 0, 9));
            if (index >= 13) {
                equal(six, run.apply(key, EMPTY, EMPTY, 29, 6), "TOTP uses 30-second steps");
                equal(run.apply(key, EMPTY, EMPTY, 30, 6), run.apply(key, EMPTY, EMPTY, 59, 6),
                    "TOTP shares the next step");
            }
        } else if (index == 16) {
            rejects(() -> run.apply(EMPTY, EMPTY, EMPTY, 0, 20));
            rejects(() -> run.apply(EMPTY, EMPTY, EMPTY, 1, 0));
            rejects(() -> run.apply(EMPTY, EMPTY, EMPTY, -1, 20));
            byte[] shorter = run.apply(EMPTY, EMPTY, EMPTY, 2, 20);
            equal(shorter, Arrays.copyOf(run.apply(EMPTY, EMPTY, EMPTY, 2, 21), 20), "PBKDF2 prefix");
        } else if (index >= 17) {
            int limit = (index == 18 ? 64 : 32) * 255;
            equal(run.apply(EMPTY, EMPTY, EMPTY, 0, 0), EMPTY, "HKDF permits empty output");
            byte[] maximum = run.apply(pattern(24), EMPTY, pattern(7), 0, limit);
            require(maximum.length == limit, "HKDF accepts the 255th block");
            equal(run.apply(pattern(24), EMPTY, pattern(7), 0, 65), Arrays.copyOf(maximum, 65),
                "HKDF requested length truncates the same expansion");
            rejects(() -> run.apply(EMPTY, EMPTY, EMPTY, 0, limit + 1));
            rejects(() -> run.apply(EMPTY, EMPTY, EMPTY, 0, -1));
        }
    }

    private static void benchmark(Operation[] operations) {
        System.out.println("profile,workload_size,repetitions,elapsed_ns");
        for (int index = 0; index < NAMES.length; ++index) {
            Operation run = operations[index];
            byte[] key = index < 4 ? EMPTY : pattern(32);
            byte[] context = index >= 17 ? pattern(24) : EMPTY;
            int[] widths = index < 12 ? new int[] {16, 256, 4096}
                : index < 16 ? new int[] {6, 7, 8} : new int[] {16, 32, 64};
            for (int width : widths) {
                byte[] input = index < 12 ? pattern(width) : index >= 16 ? pattern(16) : EMPTY;
                int size = index < 12 ? 0 : width;
                long factor = index < 12 ? 0 : index == 16 ? 1000 : index < 16 ? 100 : 0;
                int repetitions = index == 16 ? 64 : index < 12 && width == 4096 ? 800 : 2400;
                for (int i = 0; i < 16; ++i) sink = run.apply(key, input, context, factor, size)[0];
                long start = System.nanoTime();
                for (int i = 0; i < repetitions; ++i)
                    sink = run.apply(key, input, context, factor, size)[0];
                System.out.printf("%s,%d,%d,%d%n", NAMES[index], width, repetitions, System.nanoTime() - start);
            }
        }
    }

    private static byte[] pattern(int size) {
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; ++i) bytes[i] = (byte) i;
        return bytes;
    }

    private static void rejects(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Invalid parameters were accepted");
    }

    private static void equal(byte[] a, byte[] b, String message) {
        require(Arrays.equals(a, b), message);
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
