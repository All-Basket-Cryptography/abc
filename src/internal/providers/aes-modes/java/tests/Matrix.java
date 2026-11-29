import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;

public final class Matrix {
    private static final String[] NAMES = {
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-cmac",
        "aes192-cmac",
        "aes256-cmac",
        "aes128-siv",
        "aes192-siv",
        "aes256-siv",
        "aes128-kw",
        "aes192-kw",
        "aes256-kw",
        "aes128-kwp",
        "aes192-kwp",
        "aes256-kwp",
        "aes128-xts",
        "aes256-xts",
    };

    @FunctionalInterface
    public interface Transform {
        byte[] apply(byte[] key, byte[] context, byte[] input);
    }

    @FunctionalInterface
    public interface Authenticate {
        byte[] apply(byte[] key, byte[] input);
    }

    public record Operation(Transform seal, Transform open, Authenticate authenticate) {
        byte[] generate(byte[] key, byte[] context, byte[] input) {
            return authenticate == null ? seal.apply(key, context, input) : authenticate.apply(key, input);
        }
    }

    private static volatile int sink;

    public static void run(String[] args, Operation[] operations) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("supply a vector file or --bench");
        if (args[0].equals("--bench")) {
            benchmark(operations);
            return;
        }
        var hex = HexFormat.of();
        int[] cases = new int[operations.length];
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            int index = Integer.parseInt(p[0]) - 1;
            byte[] key = hex.parseHex(p[1]);
            byte[] context = hex.parseHex(p[2]);
            byte[] input = hex.parseHex(p[3]);
            byte[] expected = hex.parseHex(p[4]);
            byte[] sealed = operations[index].generate(key, context, input);
            equal(sealed, expected, NAMES[index] + " known answer");
            if (operations[index].open != null) {
                byte[] original = sealed.clone();
                equal(operations[index].open.apply(key, context, sealed), input, NAMES[index] + " open");
                equal(sealed, original, NAMES[index] + " preserves ciphertext");
            }
            ++cases[index];
        }
        for (int index = 0; index < cases.length; ++index) {
            if (cases[index] == 0) throw new AssertionError("Missing vectors for " + NAMES[index]);
            boundaries(index, operations[index]);
        }
        System.out.printf("AES modes passed %d vectors and all 20 profile boundary suites%n",
            Arrays.stream(cases).sum());
    }

    private static void equal(byte[] actual, byte[] expected, String message) {
        if (!Arrays.equals(actual, expected)) throw new AssertionError(message);
    }

    private static void rejects(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("accepted an invalid cryptographic input");
    }

    private static byte[] key(int index) {
        int bytes = index < 18 ? 16 + index % 3 * 8 : index == 18 ? 16 : 32;
        return pattern((index >= 9 && index < 12 || index >= 18) ? bytes * 2 : bytes);
    }

    private static byte[] context(int index) {
        if (index < 6 || index >= 18) return new byte[16];
        if (index >= 9 && index < 12) return "ABC benchmark context".getBytes(StandardCharsets.US_ASCII);
        return new byte[0];
    }

    private static byte[] pattern(int bytes) {
        byte[] output = new byte[bytes];
        for (int i = 0; i < bytes; ++i) output[i] = (byte) (i * 29 + 3);
        return output;
    }

    private static void boundaries(int index, Operation operation) {
        byte[] key = key(index);
        byte[] context = context(index);
        byte[] plain = pattern(32);
        rejects(() -> operation.generate(Arrays.copyOf(key, key.length - 1), context, plain));
        if (index < 3) rejects(() -> operation.generate(key, context, new byte[17]));
        if (index >= 3 && index < 6) {
            byte[] last = new byte[16];
            Arrays.fill(last, (byte) 0xff);
            byte[] sealed = operation.generate(key, last, new byte[16]);
            equal(operation.open.apply(key, last, sealed), new byte[16], "last CTR block");
            rejects(() -> operation.generate(key, last, new byte[17]));
            rejects(() -> operation.open.apply(key, last, new byte[17]));
        }
        if (index >= 9 && index < 18) {
            byte[] packet = operation.generate(key, context, plain);
            byte[] damaged = packet.clone();
            damaged[0] ^= 1;
            byte[] original = damaged.clone();
            rejects(() -> operation.open.apply(key, context, damaged));
            equal(damaged, original, "rejection preserves ciphertext");
            rejects(() -> operation.open.apply(key, context, new byte[8]));
            if (index < 12) {
                byte[] wrongContext = context.clone();
                wrongContext[0] ^= 1;
                rejects(() -> operation.open.apply(key, wrongContext, packet));
            }
        }
        if (index >= 18) {
            byte[] duplicate = key.clone();
            System.arraycopy(key, 0, duplicate, key.length / 2, key.length / 2);
            rejects(() -> operation.generate(duplicate, context, plain));
            rejects(() -> operation.generate(key, context, new byte[15]));
        }
    }

    private static void benchmark(Operation[] operations) {
        System.out.println("profile,payload_bytes,repetitions,elapsed_ns");
        for (int index = 0; index < operations.length; ++index) {
            byte[] key = key(index);
            byte[] context = context(index);
            Operation operation = operations[index];
            for (int size : new int[] {16, 256, 4096}) {
                byte[] input = pattern(size);
                int repetitions = Math.max(32, 32_768 / size);
                int observed = 0;
                for (int n = 0; n < 128; ++n) observed ^= operation.generate(key, context, input)[0];
                long start = System.nanoTime();
                for (int n = 0; n < repetitions; ++n) observed ^= operation.generate(key, context, input)[0];
                long elapsed = System.nanoTime() - start;
                sink = observed;
                System.out.printf("%s,%d,%d,%d%n", NAMES[index], size, repetitions, elapsed);
            }
        }
    }
}
