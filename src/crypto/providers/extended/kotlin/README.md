# Kotlin extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../README.md)

Import `org.allbasket.abc.extended.kotlin.ExtendedCrypto` in a Kotlin JVM
project. This Kotlin implementation uses light-weight Bouncy Castle 1.87
digest, MAC and KDF operations and the JDK 17 SunJCE AES implementation.
The separately compiled Kotlin consumer exercises the Kotlin API directly.
Use the [pinned JVM provider JAR](../../../kdf/argon2id/impl/java/bcprov.toml)
on the runtime classpath.

| Use | Kotlin entry points |
| --- | --- |
| Digests | `digest(profile, input)` selects a fixed SHA-2, SHA-3 or unkeyed BLAKE2s-256 result. `shake128(input, length)` takes a nonnegative byte length. |
| MAC and KDF | `authenticate` returns the full HMAC. `hkdf` takes an output length between zero and 255 digest blocks, in bytes, including empty IKM, salt and info. `pbkdf2` takes positive iterations and output length up to `Int.MAX_VALUE / 8` bytes. |
| Raw block | `encryptBlock` and `decryptBlock` accept a single 16-byte block without padding. Pass a 16-byte key for AES-128 or a 24-byte key for AES-192. |
| Authenticated encryption | `seal` takes a 16-byte key, 12-byte nonce and reader-known AAD and returns ciphertext followed by a 16-byte tag. `open` returns a fresh plaintext or `null` for an invalid or absent tag. |

Give every seal under the same key a unique nonce. Keep KDF work and
allocation bounded by application policy. Treat the raw block API as a
primitive for a specified construction. [Bouncy Castle Java 1.87](https://github.com/bcgit/bc-java/releases/tag/r1rv87) · [JDK 17 algorithm names](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html)

Use Kotlin 2.1.21 selected by `ABC_KOTLIN_HOME`, JDK 17, and
`ABC_BCPROV_JAR` for an offline replay. Run from the repository root.

```sh
python -B src/crypto/providers/extended/java/check.py --language kotlin
```

Use `--profile ID` to focus one profile. The receipt records exact provider,
fixture, Kotlin source, and consumer digests. Runtime comparisons cover the
published cases and input checks. [Kotlin source](src/ExtendedCrypto.kt) · [Shared vectors](../vectors.txt)

## 繁體中文

Kotlin 原生入口使用 `ByteArray`。摘要、HMAC、HKDF 與 PBKDF2 委派給固定版
Bouncy Castle，AES-128、AES-192 與 AES-128-GCM 使用 SunJCE。AES-GCM 驗證失敗
時回傳 `null`，請採用每把金鑰下唯一的 nonce。測試分別編譯 Kotlin 程式庫與
Kotlin 消費端；回執附上工具及來源雜湊。
