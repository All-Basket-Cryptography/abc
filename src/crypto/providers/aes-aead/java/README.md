# Java AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../README.md)

Use `org.allbasket.abc.aesaead.AesAead` with JDK 17. The static methods
`seal(profile, key, nonce, aad, plaintext)` and `open(profile, key, nonce, aad, packet)`
take byte arrays. Choose `Profile.AES192_GCM`, `AES128_CCM`, `AES192_CCM`,
or `AES256_CCM`. The seal result is ciphertext followed by a 16-byte
authentication tag. Open returns an `Optional<byte[]>` with freshly
allocated plaintext only after verification. Empty means an invalid or
incomplete tag. Invalid lengths for the key, nonce or payload raise
`IllegalArgumentException`. Supply a unique 12-byte nonce for every seal
under a given key.

The AES-192-GCM profile uses SunJCE. The CCM profiles use the lightweight
CCM API in Bouncy Castle 1.87. The maximum CCM plaintext size is
16,777,215 bytes because the nonce leaves a three-byte message-length
field. The GCM adapter caps one-shot plaintext at
`Integer.MAX_VALUE - 16` bytes. AAD is also a Java byte array.
[JDK 17 AEAD requirements](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/javax/crypto/Cipher.html) ·
[NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[Pinned provider JAR](../../../kdf/argon2id/impl/java/bcprov.toml)

From the repository root, select JDK 17 with `ABC_JAVA_HOME` if needed
and set `ABC_BCPROV_JAR` to the pinned archive for an offline replay.

```sh
python -B src/crypto/providers/aes-aead/java/check.py --language java
```

Add `--profile aes192-gcm` or any other supported profile ID to select
its rows. The checker validates the pinned JAR, builds a library and a
separate Java consumer, and reports vector and provider hashes.
[Shared vectors](../vectors.txt) · [Java source](src/org/allbasket/abc/aesaead/AesAead.java)

## 繁體中文

Java 入口使用 JDK 17。AES-192-GCM 由 SunJCE 執行，AES-128／192／256-CCM
使用固定版 Bouncy Castle 1.87。加密輸出為密文接完整的 16 位元組標籤。
解密成功才回傳新配置的明文陣列。若標籤不完整或驗證失敗，回傳空的
`Optional`。每把金鑰下每次加密都需要唯一的 12 位元組 nonce。
CCM 單次明文至多 16,777,215 位元組。程序會分開編譯程式庫及消費端，
再核對公開向量、錯誤輸入和認證拒絕。
