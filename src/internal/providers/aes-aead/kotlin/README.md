# Kotlin AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import `Aes192Gcm`, `Aes128Ccm`, `Aes192Ccm` or `Aes256Ccm` from
`org.allbasket.abc.algorithms.kotlin` in a Kotlin JVM project. Each
object exposes `seal(key, nonce, aad, plaintext)` and
`open(key, nonce, aad, packet)` with `ByteArray` inputs. The shared
build compiles the algorithm objects and the provider adapter into
one JAR. Seal returns ciphertext followed by its 16-byte tag.
Open returns fresh plaintext after authentication or `null` for an
invalid or incomplete tag. Invalid key or nonce sizes and out-of-profile
payload lengths raise `IllegalArgumentException`.

The GCM implementation uses JDK 17 SunJCE. The three CCM profiles use
Bouncy Castle 1.87. Use a unique 12-byte nonce for every seal under one
key. The CCM plaintext limit is 16,777,215 bytes. GCM accepts at most
`Int.MAX_VALUE - 16` for a one-shot plaintext. AAD is a JVM byte array.
[NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) ·
[Pinned provider JAR](../../../../crypto/kdf/argon2id/impl/java/bcprov.toml)

Select Kotlin 2.1.21 with `ABC_KOTLIN_HOME`, plus JDK 17 and the
`ABC_BCPROV_JAR` environment variable for offline provider selection.

```sh
python -B src/internal/providers/aes-aead/java/check.py --language kotlin
```

The runner compiles distinct Kotlin library and consumer JARs, then
executes the shared vectors and rejection cases through the algorithm
objects. [AES-192-GCM source](../../../../crypto/aead/aes192-gcm/impl/kotlin/Aes192Gcm.kt) · [Shared Kotlin provider adapter](src/AesAead.kt) · [Shared vectors](../vectors.txt)
