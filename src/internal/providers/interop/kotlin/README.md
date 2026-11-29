# Kotlin interoperability profiles

[Interop profile index](../README.md) · [Shared JVM implementation](../java/README.md)

The public algorithm objects are built with Kotlin JVM and target Java 17.
They accept `ByteArray` inputs and delegate to the shared Java provider
with Bouncy Castle 1.87. The OTP moving factor is a `Long` that carries
the unsigned 64-bit bit pattern.

Set `ABC_KOTLIN_HOME` to the compiler installation and `ABC_BCPROV_JAR`
to the pinned provider jar. The consumer builds the SDK separately from
the test program and runs published vectors and input boundaries.

```sh
python -B src/internal/providers/interop/java/check.py --language kotlin
python -B src/internal/providers/interop/java/check.py --language kotlin --bench
```
