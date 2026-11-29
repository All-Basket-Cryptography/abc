# Java extended profiles

[Extended profiles](../README.md) · [Algorithm families](../../../README.md)

Use the static methods of `org.allbasket.abc.extended.ExtendedCrypto` with
JDK 17 and the [pinned Bouncy Castle JAR](../../../kdf/argon2id/impl/java/bcprov.toml).
The library and its separately compiled Java consumer need the provider on
the classpath. The API takes raw byte arrays and returns owned results.

| Operation | Java API and provider |
| --- | --- |
| Fixed digest and XOF | `digest(profile, input)` uses the requested SHA-2, SHA-3 or unkeyed BLAKE2s-256 digest. `shake128(input, length)` uses SHAKE128. Bouncy Castle 1.87 supplies both. |
| MAC and KDF | `authenticate(profile, key, input)`, `hkdf(profile, ikm, salt, info, length)`, and `pbkdf2(profile, password, salt, iterations, length)` use the exact Bouncy Castle 1.87 digest and construction. |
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
python -B src/crypto/providers/extended/java/check.py --language java
```

The checker verifies the pinned JAR and builds separately compiled library
and consumer artifacts. The JSON record identifies the vector and source
hashes, provider JAR hash, and runtime. Use `--profile ID` to select one
profile. The shared fixture checks bytes and rejection behavior. Provider
internals and optimized machine-code leakage have separate assurance
requirements. [Shared vectors](../vectors.txt) · [Java API source](src/org/allbasket/abc/extended/ExtendedCrypto.java)

## 繁體中文

Java 入口使用 JDK 17，摘要、訊息認證與金鑰衍生固定使用 Bouncy Castle
1.87，AES 使用 SunJCE。API 採位元組陣列。SHAKE128 的輸出長度可為零，
HKDF 允許空白 salt、info 和輸入材料。AES-GCM 回傳密文接 16 位元組標籤，
驗證失敗時回傳空的 `Optional`。同一金鑰請為每次加密分配唯一 nonce。
以本頁命令核對實際類別與供應者的向量相容性。
