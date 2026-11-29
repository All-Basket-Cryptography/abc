# Kotlin signature verification

[Provider guide](../README.md) · [Signature SDKs](../../../../crypto/signature/README.md) · [JVM core](../java/README.md)

Import the desired profile object from `org.allbasket.abc.algorithms.kotlin`.
Its `verify(publicKey, message, signature)` method consumes `ByteArray`
inputs and returns a boolean. The Kotlin wrappers delegate cryptographic
work to the Java 17 core and its Bouncy Castle 1.87 dependency.

With JDK 17, `ABC_KOTLIN_HOME` pointing to a Kotlin compiler installation and
`ABC_BCPROV_JAR` pointing to the pinned provider JAR, run the separate Kotlin
consumer from the repository root.

```sh
python -B src/internal/providers/signature-verification/java/check.py --language kotlin
python -B src/internal/providers/signature-verification/java/check.py --language kotlin --bench
```

The benchmark times calls to the public Kotlin SDK, including the shared
provider's validation, hashing and signature verification. Each profile uses
16-, 256- and 4,096-byte messages from the [public corpus](../vectors.txt).
