import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import org.allbasket.abc.algorithms.*;

public final class Checks {
    private static final HexFormat HEX = HexFormat.of();
    private static final String[] PROFILES = {
        "cshake128",
        "cshake256",
        "kmac128",
        "kmac256",
        "kmacxof128",
        "kmacxof256",
        "tuplehash128",
        "tuplehash256",
        "tuplehashxof128",
        "tuplehashxof256",
        "parallelhash128",
        "parallelhash256",
        "parallelhashxof128",
        "parallelhashxof256",
        "turboshake128",
        "turboshake256",
        "kt128",
        "kt256",
        "ascon-hash256",
        "ascon-xof128",
    };
    private static volatile int sink;

    private record Inputs(byte[] message, byte[] name, byte[] custom, byte[] key, byte[][] tuple,
                          int blockSize, int domain, int length) {}

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("--benchmark")) {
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
            byte[][] tuple = fields[5].equals("-") ? new byte[0][]
                : Arrays.stream(fields[5].split(",", -1)).map(HEX::parseHex).toArray(byte[][]::new);
            Inputs inputs = new Inputs(HEX.parseHex(fields[1]), HEX.parseHex(fields[2]), HEX.parseHex(fields[3]),
                HEX.parseHex(fields[4]), tuple, Integer.parseInt(fields[6]), Integer.parseInt(fields[7]),
                Integer.parseInt(fields[8]));
            boolean reject = fields[9].equals("!");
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
            if (reject || !Arrays.equals(actual, HEX.parseHex(fields[9]))) {
                throw new AssertionError("Sponge mismatch at line " + line + " for " + fields[0]);
            }
            values++;
        }
        if (values == 0) {
            throw new AssertionError("No sponge vectors executed");
        }
        System.out.printf("passed %d vectors (%d results, %d rejections)%n", values + rejections, values, rejections);
    }

    private static byte[] evaluate(String profile, Inputs row) {
        return switch (profile) {
            case "cshake128" -> CShake128.digest(row.message, row.name, row.custom, row.length);
            case "cshake256" -> CShake256.digest(row.message, row.name, row.custom, row.length);
            case "kmac128" -> Kmac128.authenticate(row.key, row.message, row.custom, row.length);
            case "kmac256" -> Kmac256.authenticate(row.key, row.message, row.custom, row.length);
            case "kmacxof128" -> KmacXof128.authenticate(row.key, row.message, row.custom, row.length);
            case "kmacxof256" -> KmacXof256.authenticate(row.key, row.message, row.custom, row.length);
            case "tuplehash128" -> TupleHash128.digest(row.tuple, row.custom, row.length);
            case "tuplehash256" -> TupleHash256.digest(row.tuple, row.custom, row.length);
            case "tuplehashxof128" -> TupleHashXof128.digest(row.tuple, row.custom, row.length);
            case "tuplehashxof256" -> TupleHashXof256.digest(row.tuple, row.custom, row.length);
            case "parallelhash128" -> ParallelHash128.digest(row.message, row.blockSize, row.custom, row.length);
            case "parallelhash256" -> ParallelHash256.digest(row.message, row.blockSize, row.custom, row.length);
            case "parallelhashxof128" -> ParallelHashXof128.digest(row.message, row.blockSize, row.custom, row.length);
            case "parallelhashxof256" -> ParallelHashXof256.digest(row.message, row.blockSize, row.custom, row.length);
            case "turboshake128" -> TurboShake128.digest(row.message, row.domain, row.length);
            case "turboshake256" -> TurboShake256.digest(row.message, row.domain, row.length);
            case "kt128" -> Kt128.digest(row.message, row.custom, row.length);
            case "kt256" -> Kt256.digest(row.message, row.custom, row.length);
            case "ascon-hash256" -> AsconHash256.digest(row.message);
            case "ascon-xof128" -> AsconXof128.digest(row.message, row.length);
            default -> throw new AssertionError("Unknown sponge profile " + profile);
        };
    }

    private static void benchmark() {
        byte[] custom = "ABC benchmark".getBytes(StandardCharsets.US_ASCII);
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 0xa5);
        System.out.println("profile,bytes,repetitions,ns_per_op");
        for (String profile : PROFILES) {
            for (int size : new int[] {64, 4096, 65536}) {
                byte[] message = new byte[size];
                for (int i = 0; i < size; i++) {
                    message[i] = (byte) (i % 251);
                }
                Inputs row = new Inputs(message, new byte[0], custom, key, new byte[][] {message}, 8192, 0x1f, 32);
                int repetitions = Math.max(16, Math.min(2048, 1048576 / size));
                int checksum = 0;
                for (int i = 0; i < Math.min(repetitions, 64); i++) {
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
