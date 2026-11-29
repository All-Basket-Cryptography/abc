import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

public final class Matrix {
    private static final int[] WORKLOADS = {16, 256, 4096};
    private static final String[] NAMES = {
        "rsa2048-pkcs1-sha256",
        "rsa2048-pkcs1-sha384",
        "rsa2048-pkcs1-sha512",
        "rsa2048-pss-sha256",
        "rsa2048-pss-sha384",
        "rsa2048-pss-sha512",
        "rsa3072-pkcs1-sha256",
        "rsa3072-pkcs1-sha384",
        "rsa3072-pkcs1-sha512",
        "rsa3072-pss-sha256",
        "rsa3072-pss-sha384",
        "rsa3072-pss-sha512",
        "rsa4096-pkcs1-sha256",
        "rsa4096-pss-sha512",
        "ecdsa-p384-sha256",
        "ecdsa-p384-sha384",
        "ecdsa-p384-sha512",
        "ecdsa-p521-sha512",
        "ecdsa-secp256k1-sha256",
        "ecdsa-p256-sha384",
    };

    @FunctionalInterface
    public interface Verification {
        boolean verify(byte[] key, byte[] message, byte[] signature);
    }

    private record TestVector(int profile, byte[] key, byte[] message, byte[] signature,
                              boolean accepts, int line) {
        boolean verifyWith(Verification verify) {
            return verify.verify(key, message, signature);
        }
    }

    public static void run(String[] args, Verification[] verifications) throws Exception {
        if (args.length < 1 || args.length > 2 || (args.length == 2 && !args[1].equals("--bench"))) {
            throw new IllegalArgumentException("Usage: Checks vectors.txt [--bench]");
        }
        List<TestVector> vectors = readVectors(Path.of(args[0]));
        if (args.length == 2) {
            benchmark(vectors, verifications);
            return;
        }
        int[] valid = new int[NAMES.length];
        int[] invalid = new int[NAMES.length];
        for (var vector : vectors) {
            int profile = vector.profile;
            byte[] key = vector.key.clone();
            byte[] message = vector.message.clone();
            byte[] signature = vector.signature.clone();
            if (vector.verifyWith(verifications[profile]) != vector.accepts) {
                throw new AssertionError(NAMES[profile] + " failed vector at line " + vector.line);
            }
            if (!Arrays.equals(key, vector.key) || !Arrays.equals(message, vector.message)
                || !Arrays.equals(signature, vector.signature)) {
                throw new AssertionError(NAMES[profile] + " modified a verifier input");
            }
            ++(vector.accepts ? valid : invalid)[profile];
        }
        for (int i = 0; i < NAMES.length; i++) {
            if (valid[i] == 0 || invalid[i] == 0) {
                throw new AssertionError("Missing acceptance or rejection vectors for " + NAMES[i]);
            }
        }
        System.out.printf("Verified %d vectors across %d public SDKs%n", vectors.size(), NAMES.length);
    }

    private static List<TestVector> readVectors(Path path) throws Exception {
        var vectors = new ArrayList<TestVector>();
        var hex = HexFormat.of();
        int lineNumber = 0;
        for (String line : Files.readAllLines(path)) {
            ++lineNumber;
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] fields = line.split("\\|", -1);
            if (fields.length != 5 || !(fields[4].equals("0") || fields[4].equals("1"))) {
                throw new IllegalArgumentException("Invalid vector at line " + lineNumber);
            }
            int profile = Integer.parseInt(fields[0]) - 1;
            if (profile < 0 || profile >= NAMES.length) {
                throw new IllegalArgumentException("Unknown profile at line " + lineNumber);
            }
            vectors.add(new TestVector(profile, hex.parseHex(fields[1]), hex.parseHex(fields[2]),
                hex.parseHex(fields[3]), fields[4].equals("1"), lineNumber));
        }
        return vectors;
    }

    private static void benchmark(List<TestVector> vectors, Verification[] verifications) {
        System.out.println("profile,workload_size,repetitions,elapsed_ns");
        for (int profile = 0; profile < NAMES.length; ++profile) {
            Verification verify = verifications[profile];
            for (int size : WORKLOADS) {
                TestVector sample = benchmarkVector(vectors, profile, size);
                for (int warmup = 0; warmup < 20; ++warmup) {
                    if (!sample.verifyWith(verify)) throw new AssertionError("Benchmark warmup failed");
                }
                int repetitions = 0;
                long elapsed;
                long start = System.nanoTime();
                do {
                    if (!sample.verifyWith(verify)) throw new AssertionError("Benchmark verification failed");
                    ++repetitions;
                    elapsed = System.nanoTime() - start;
                } while (elapsed < 40_000_000);
                System.out.printf("%s,%d,%d,%d%n", NAMES[profile], size, repetitions, elapsed);
            }
        }
    }

    private static TestVector benchmarkVector(List<TestVector> vectors, int profile, int size) {
        return vectors.stream()
            .filter(v -> v.profile == profile && v.accepts && v.message.length == size)
            .findFirst()
            .orElseThrow(() -> new AssertionError("Missing benchmark vector for " + NAMES[profile] + "/" + size));
    }
}
