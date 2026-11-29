# XChaCha in Java · Java 實作

The JDK 17 SDK exposes `org.allbasket.abc.xchacha.XChaCha`. `xor(key, nonce, counter, input)` returns an owned XChaCha20 result. The `long` counter must fit an unsigned 32-bit integer. `seal(key, nonce, aad, plaintext)` returns ciphertext followed by the full 16-byte tag. `open(key, nonce, aad, packet)` returns owned plaintext after authentication or `null` for an invalid or incomplete tag. A structurally invalid key, nonce or counter raises `IllegalArgumentException`.

Bouncy Castle 1.87 supplies the ChaCha permutation, stream cipher and XChaCha20-Poly1305. The raw adapter uses the original ChaCha layout with a zero high counter word, which matches the XChaCha IETF state over the admitted range. A range check prevents requests that would consume a block past `0xffffffff`. ABC keeps intermediate plaintext private and clears it on authentication failure. Java array lengths also bound the maximum size of a single call.

JDK 17 套件提供 `xor`、`seal`、`open`。金鑰固定為 32 位元組，nonce 固定為 24 位元組。同一金鑰下的 nonce 必須唯一，串流與 AEAD 應使用各自的金鑰。串流只提供保密，適用於明確要求此格式的協定。加密結果附完整 16 位元組標籤，驗證失敗時回傳 `null` 並清除暫存明文。

From the repository root, load the [Windows environment](../../../../../tools/build/README.md#windows-local-storage) on Windows and run the separately compiled consumer. Set `ABC_JAVA_HOME` for a JDK location outside `PATH` and `ABC_BCPROV_JAR` for an offline copy of the pinned provider.

```sh
python -B src/crypto/providers/xchacha/java/check.py --language java
```

See the [XChaCha profiles](../README.md) for the portable limits and evidence, the [shared vectors](../vectors.txt) for exact bytes, and the [XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) for the construction and published test cases.
