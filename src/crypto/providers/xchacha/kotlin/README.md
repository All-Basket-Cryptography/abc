# XChaCha in Kotlin · Kotlin 實作

The Kotlin 2.1.21 SDK targets JDK 17 and exposes `org.allbasket.abc.xchacha.kotlin.XChaCha`. `xor(key, nonce, counter, input)` accepts a `UInt` block counter and returns an owned XChaCha20 result. `seal(key, nonce, aad, plaintext)` appends the full 16-byte tag to the ciphertext. `open(key, nonce, aad, packet)` returns owned plaintext after authentication or `null` for an invalid or incomplete tag. Invalid key and nonce lengths or a request that would wrap the counter raise `IllegalArgumentException`.

Bouncy Castle 1.87 supplies the ChaCha permutation, stream cipher and XChaCha20-Poly1305. The raw adapter starts the original ChaCha engine with a zero high counter word and checks the range before processing so every block matches the IETF layout. ABC keeps intermediate plaintext private and clears it on authentication failure.

此套件提供 Kotlin 的 `UInt` 計數器與 `ByteArray` 介面。金鑰固定為 32 位元組，nonce 固定為 24 位元組。同一金鑰下的 nonce 必須唯一，串流與 AEAD 應使用各自的金鑰。需要驗證內容與 AAD 時使用 `seal` 和 `open`。標籤錯誤或不完整時，`open` 回傳 `null`。

From the repository root, load the [Windows environment](../../../../../tools/build/README.md#windows-local-storage) on Windows, set `ABC_KOTLIN_HOME` to the pinned compiler, and run the separately compiled consumer. Set `ABC_BCPROV_JAR` for an offline copy of the provider.

```sh
python -B src/crypto/providers/xchacha/java/check.py --language kotlin
```

See the [XChaCha profiles](../README.md) for usage, security and evidence, the [shared vectors](../vectors.txt) for exact bytes, and the [XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) for the construction and published test cases.
