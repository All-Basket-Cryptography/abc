# Java AES authenticated encryption

[AES AEAD profiles](../README.md) · [Algorithm families](../../../../crypto/README.md)

Import `Aes192Gcm`, `Aes128Ccm`, `Aes192Ccm` or `Aes256Ccm` from
`org.allbasket.abc.algorithms` with JDK 17. Each class exposes
`seal(key, nonce, aad, plaintext)` and `open(key, nonce, aad, packet)`.
Inputs are byte arrays. The shared build compiles the classes and the
provider adapter into one JAR. The seal result is ciphertext followed by a 16-byte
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
[Pinned provider JAR](../../../../crypto/kdf/argon2id/impl/java/bcprov.toml)

From the repository root, select JDK 17 with `ABC_JAVA_HOME` if needed
and set `ABC_BCPROV_JAR` to the pinned archive for an offline replay.

```sh
python -B src/internal/providers/aes-aead/java/check.py --language java
```

Add `--profile aes192-gcm` or any other supported profile ID to select
its rows. The checker verifies the pinned JAR and builds the library and
consumer separately. The consumer runs the vectors and rejection cases
through the algorithm classes.
[Shared vectors](../vectors.txt) · [AES-192-GCM source](../../../../crypto/aead/aes192-gcm/impl/java/Aes192Gcm.java) · [Shared Java provider adapter](src/org/allbasket/abc/aesaead/AesAead.java)
