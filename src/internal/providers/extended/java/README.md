# Java extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import the class for the algorithm you use from `org.allbasket.abc.algorithms`,
such as `Sha384` or `Aes128Gcm`. The shared Java build compiles these classes
along with the provider adapters into one JAR. Use JDK 17 with the pinned
Bouncy Castle JAR on the classpath. The API takes raw byte arrays and
returns owned results. [Provider pin](../../../../crypto/kdf/argon2id/impl/java/bcprov.toml) · [SHA-384 source](../../../../crypto/hash/sha384/impl/java/Sha384.java)

| Operation | Java API and provider |
| --- | --- |
| Fixed digest and XOF | `Sha384.digest(input)` returns a fixed digest. `Shake128.digest(input, length)` uses SHAKE128. Bouncy Castle 1.87 supplies the SHA-2, SHA-3 and unkeyed BLAKE2s-256 digests and SHAKE128. |
| MAC and KDF | `HmacSha384.authenticate(key, input)`, `HkdfSha384.derive(ikm, salt, info, length)`, and `Pbkdf2HmacSha384.derive(password, salt, iterations, length)` use Bouncy Castle 1.87. |
| AES | `encryptBlock` and `decryptBlock` call SunJCE for a single 16-byte block with no padding. AES-128 requires a 16-byte key and AES-192 a 24-byte key. |
| AES-128-GCM | `seal(key, nonce, aad, plaintext)` returns ciphertext followed by a 16-byte tag. `open(key, nonce, aad, sealed)` returns an `Optional<byte[]>` and yields empty on tag or framing rejection. Both use SunJCE with 16-byte keys and 12-byte nonces. |

SHAKE128 accepts zero or more output bytes. HKDF accepts zero to 255
digest-sized blocks of output, measured in bytes. An empty salt uses the
RFC default. PBKDF2 requires positive iterations and output length, with
a provider bound of `Integer.MAX_VALUE / 8` output bytes. Password inputs
are binary. Keep cost parameters within the application's resource budget.
Allocate a unique nonce for each AES-GCM seal under the same key. Use the
raw block API only as part of a specified construction. [JDK 17 algorithm names](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html) · [Bouncy Castle Java 1.87](https://github.com/bcgit/bc-java/releases/tag/r1rv87)

From the repository root, use `ABC_JAVA_HOME` or select JDK 17 on PATH. Set
`ABC_BCPROV_JAR` to a locally cached pinned JAR for an offline replay.

```sh
python -B src/internal/providers/extended/java/check.py --language java
```

The checker verifies the pinned JAR, then compiles the consumer separately
and runs the shared vectors and rejection cases through the algorithm classes.
Use `--profile ID` to select one profile. [Shared vectors](../vectors.txt) · [Shared Java provider adapter](src/org/allbasket/abc/extended/ExtendedCrypto.java)
