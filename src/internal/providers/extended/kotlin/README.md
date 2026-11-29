# Kotlin extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import the object for the algorithm you use from `org.allbasket.abc.algorithms.kotlin`,
such as `Sha384` or `Aes128Gcm`, and pass byte inputs as `ByteArray`.
The shared Kotlin build compiles these objects and their provider adapters
into one JAR. The adapter uses Bouncy Castle 1.87 for digest, MAC and KDF
operations and SunJCE for AES. Keep the pinned Bouncy Castle JAR on the
runtime classpath. [Provider pin](../../../../crypto/kdf/argon2id/impl/java/bcprov.toml) · [SHA-384 source](../../../../crypto/hash/sha384/impl/kotlin/Sha384.kt)

| Use | Kotlin entry points |
| --- | --- |
| Digests | `Sha384.digest(input)` returns a fixed digest. `Shake128.digest(input, length)` takes a nonnegative byte length. |
| MAC and KDF | `HmacSha384.authenticate` returns the full HMAC. `HkdfSha384.derive` accepts output lengths between zero and 255 digest blocks, in bytes, and accepts empty IKM, salt and info. `Pbkdf2HmacSha384.derive` takes positive iterations and output lengths up to `Int.MAX_VALUE / 8` bytes. |
| Raw block | `encryptBlock` and `decryptBlock` accept a single 16-byte block without padding. Pass a 16-byte key for AES-128 or a 24-byte key for AES-192. |
| Authenticated encryption | `seal` takes a 16-byte key, 12-byte nonce and reader-known AAD and returns ciphertext followed by a 16-byte tag. `open` returns a fresh plaintext or `null` for an invalid or absent tag. |

Give every seal under the same key a unique nonce. Keep KDF work and
allocation bounded by application policy. Treat the raw block API as a
primitive for a specified construction. [Bouncy Castle Java 1.87](https://github.com/bcgit/bc-java/releases/tag/r1rv87) · [JDK 17 algorithm names](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html)

Use Kotlin 2.1.21 selected by `ABC_KOTLIN_HOME`, JDK 17, and
`ABC_BCPROV_JAR` for an offline replay. Run from the repository root.

```sh
python -B src/internal/providers/extended/java/check.py --language kotlin
```

Use `--profile ID` to focus one profile. The checker builds the library and
consumer separately and runs the vectors and rejection cases through the
algorithm objects. [Shared Kotlin provider adapter](src/ExtendedCrypto.kt) · [Shared vectors](../vectors.txt)
