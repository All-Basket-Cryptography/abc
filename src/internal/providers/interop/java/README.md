# Java interoperability profiles

[Interop profile index](../README.md) · [Kotlin SDK](../kotlin/README.md)

The public algorithm classes use Java 17 and the shared
`org.allbasket.abc.internal.interop.InteropProvider`. The provider uses the
Bouncy Castle 1.87 lightweight digest and HMAC APIs without registering a
JCA provider. The RFC 4226 and RFC 6238 OTP operations generate ASCII
decimal codes from explicit moving factors. TOTP uses epoch zero and a
30-second step. Java `long` carries the full unsigned 64-bit bit pattern.
The API leaves verification windows, rate limiting and replay state to the
application.

Use `--bcprov` or `ABC_BCPROV_JAR` to select the pinned
`bcprov-jdk18on-1.87.jar`. Run the consumer against the shared corpus.

```sh
python -B src/internal/providers/interop/java/check.py --language java
python -B src/internal/providers/interop/java/check.py --language java --bench
```

The consumer invokes all 20 public classes. Each benchmark row records
the profile, workload size, repetitions and elapsed nanoseconds.
[Bouncy Castle bcprov 1.87](https://central.sonatype.com/artifact/org.bouncycastle/bcprov-jdk18on/1.87)
