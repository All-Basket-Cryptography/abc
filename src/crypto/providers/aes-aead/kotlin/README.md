# Kotlin AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../README.md)

Import `org.allbasket.abc.aesaead.kotlin.AesAead` in a Kotlin JVM project.
The methods `seal(profile, key, nonce, aad, plaintext)` and
`open(profile, key, nonce, aad, packet)` take Kotlin `ByteArray` values.
Select `Profile.AES192_GCM` or `Profile.AES128_CCM`, `AES192_CCM`,
`AES256_CCM`. Seal returns ciphertext followed by its 16-byte tag.
Open returns fresh plaintext after authentication or `null` for an
invalid or incomplete tag. Invalid key or nonce sizes and out-of-profile
payload lengths raise `IllegalArgumentException`.

The GCM implementation uses JDK 17 SunJCE. The three CCM profiles use
Bouncy Castle 1.87. Use a unique 12-byte nonce for every seal under one
key. The CCM plaintext limit is 16,777,215 bytes. GCM accepts at most
`Int.MAX_VALUE - 16` for a one-shot plaintext. AAD is a JVM byte array.
[NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) ·
[Pinned provider JAR](../../../kdf/argon2id/impl/java/bcprov.toml)

Select Kotlin 2.1.21 with `ABC_KOTLIN_HOME`, plus JDK 17 and the
`ABC_BCPROV_JAR` environment variable for offline provider selection.

```sh
python -B src/crypto/providers/aes-aead/java/check.py --language kotlin
```

The runner compiles distinct Kotlin library and consumer JARs, then
executes the shared vectors and validation cases through the native Kotlin API.
[Kotlin source](src/AesAead.kt) · [Shared vectors](../vectors.txt)

## 繁體中文

Kotlin JVM 的公開方法接收 `ByteArray`，可選 AES-192-GCM 與三種
AES-CCM 金鑰長度。SunJCE 處理 GCM，Bouncy Castle 1.87 處理 CCM。
輸出為密文接完整 16 位元組標籤。認證失敗回傳 `null`。每把金鑰
的每次加密都須有唯一的 12 位元組 nonce。測試以固定 JVM 工具鏈
分開編譯 Kotlin 程式庫及消費端，重跑向量和輸入邊界。
