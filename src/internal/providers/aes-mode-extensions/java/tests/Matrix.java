import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;

final class Matrix {
    private static final int REPETITIONS = 100;
    private static final HexFormat HEX = HexFormat.of();

    interface Transform {
        byte[] call(byte[] key, byte[] context, byte[] input);
    }

    interface Verify {
        boolean call(byte[] key, byte[] nonce, byte[] aad, byte[] tag);
    }

    record Sdk(String name, Transform seal, Transform open, Verify verify) {}
    record Vector(Sdk sdk, byte[] key, byte[] context, byte[] input, byte[] output) {}

    static Sdk cipher(String name, Transform seal, Transform open) {
        return new Sdk(name, seal, open, null);
    }

    static Sdk mac(String name, Transform authenticate, Verify verify) {
        return new Sdk(name, authenticate, null, verify);
    }

    static void run(Sdk[] sdks, String[] arguments, String language) throws IOException {
        boolean benchmark = arguments.length == 2 && arguments[1].equals("--bench");
        if (arguments.length == 0 || arguments.length > 2 || arguments.length == 2 && !benchmark) {
            throw new IllegalArgumentException("Usage: Checks <vectors> [--bench]");
        }
        int count = 0;
        var measured = new HashSet<String>();
        var workloads = new ArrayList<Vector>();
        try (var source = Files.newBufferedReader(Path.of(arguments[0]))) {
            for (String line; (line = source.readLine()) != null;) {
                if (line.isBlank() || line.startsWith("#")) continue;
                String[] fields = line.split("\\|", -1);
                var sdk = sdks[Integer.parseInt(fields[0]) - 1];
                var vector = new Vector(sdk, HEX.parseHex(fields[1]), HEX.parseHex(fields[2]),
                                        HEX.parseHex(fields[3]), fields[4].equals("-") ? null : HEX.parseHex(fields[4]));
                exercise(vector, sdk.name + ", vector " + ++count);
                int size = vector.input.length;
                if (benchmark && vector.output != null && benchmarkSize(sdk.name, size)
                    && measured.add(sdk.name + "," + size)) {
                    workloads.add(vector);
                }
            }
        }
        if (benchmark) {
            if (workloads.size() != sdks.length * 3) throw new AssertionError("Missing benchmark vectors");
            measure(workloads);
        } else {
            System.out.println(count + " AES mode vectors passed (" + language + ")");
        }
    }

    private static boolean benchmarkSize(String name, int inputSize) {
        return name.contains("-cbc-cs") ? inputSize == 17 || inputSize == 257 || inputSize == 4097
                                        : inputSize == 16 || inputSize == 256 || inputSize == 4096;
    }

    private static void check(boolean actual, String label) {
        if (!actual) throw new AssertionError(label);
    }

    private static void reject(Runnable call, String label) {
        try {
            call.run();
        } catch (IllegalArgumentException rejected) {
            return;
        }
        throw new AssertionError(label + ": invalid input accepted");
    }

    private static void exercise(Vector vector, String label) {
        var sdk = vector.sdk;
        byte[] key = vector.key;
        byte[] context = vector.context;
        byte[] input = vector.input;
        byte[] expected = vector.output;
        if (expected == null) {
            reject(() -> sdk.seal.call(key, context, input), label);
            if (sdk.verify != null) check(!sdk.verify.call(key, context, input, new byte[16]), label);
            else reject(() -> sdk.open.call(key, context, input), label);
            return;
        }
        check(Arrays.equals(sdk.seal.call(key, context, input), expected), label + ": forward");
        if (sdk.verify == null) {
            check(Arrays.equals(sdk.open.call(key, context, expected), input), label + ": open");
        } else {
            check(sdk.verify.call(key, context, input, expected), label + ": verify");
            byte[] altered = expected.clone();
            altered[0] ^= 1;
            check(!sdk.verify.call(key, context, input, altered), label + ": altered tag");
            check(!sdk.verify.call(key, context, input, Arrays.copyOf(expected, 15)), label + ": truncated tag");
        }
    }

    private static void measure(List<Vector> workloads) {
        System.out.println("profile,operation,workload_size,repetitions,elapsed_ns");
        for (Vector vector : workloads) {
            var sdk = vector.sdk;
            boolean mac = sdk.verify != null;
            int size = vector.input.length;
            timeTransform(vector, sdk.seal, vector.input, vector.output, mac ? "authenticate" : "seal");
            if (mac) {
                boolean accepted = false;
                long start = System.nanoTime();
                for (int i = 0; i < REPETITIONS; i++) {
                    accepted = sdk.verify.call(vector.key, vector.context, vector.input, vector.output);
                }
                long elapsed = System.nanoTime() - start;
                check(accepted, sdk.name + ": benchmark verification");
                print(sdk.name, "verify", size, elapsed);
            } else {
                timeTransform(vector, sdk.open, vector.output, vector.input, "open");
            }
        }
    }

    private static void timeTransform(Vector vector, Transform run, byte[] input, byte[] expected,
                                      String operation) {
        byte[] result = null;
        long start = System.nanoTime();
        for (int i = 0; i < REPETITIONS; i++) result = run.call(vector.key, vector.context, input);
        long elapsed = System.nanoTime() - start;
        check(Arrays.equals(result, expected), vector.sdk.name + ": benchmark " + operation);
        print(vector.sdk.name, operation, vector.input.length, elapsed);
    }

    private static void print(String name, String operation, int size, long elapsed) {
        System.out.println(String.join(",", name, operation, Integer.toString(size),
                                      Integer.toString(REPETITIONS), Long.toString(elapsed)));
    }
}
