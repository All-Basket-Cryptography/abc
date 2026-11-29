# XChaCha in Kotlin

[Provider and vectors](../README.md)

Import `XChaCha20` or `XChaCha20Poly1305` from `org.allbasket.abc.algorithms.kotlin`. The shared Kotlin 2.1.21 build targets JDK 17 and compiles both objects with their adapter into one JAR. `XChaCha20.xor(key, nonce, counter, input)` accepts a `UInt` block counter and returns an owned result. `XChaCha20Poly1305.seal(key, nonce, aad, plaintext)` appends the full 16-byte tag to the ciphertext. `XChaCha20Poly1305.open(key, nonce, aad, packet)` returns owned plaintext after authentication or `null` for an invalid or incomplete tag. Invalid key and nonce lengths or a request that would wrap the counter raise `IllegalArgumentException`. [XChaCha20 source](../../../../crypto/cipher/xchacha20/impl/kotlin/XChaCha20.kt) · [XChaCha20-Poly1305 source](../../../../crypto/aead/xchacha20-poly1305/impl/kotlin/XChaCha20Poly1305.kt)

Byte inputs use `ByteArray`. Both profiles take a 32-byte key and 24-byte
nonce. Use a unique nonce per
encryption under each key and separate keys for the raw stream and AEAD.
The raw stream provides confidentiality only.

Bouncy Castle 1.87 supplies the ChaCha permutation, stream cipher and XChaCha20-Poly1305. The raw adapter starts the original ChaCha engine with a zero high counter word and checks the range before processing so every block matches the IETF layout. ABC keeps intermediate plaintext private and clears it on authentication failure.

From the repository root, load the [Windows environment](../../../../../tools/build/README.md#windows-local-storage) on Windows, set `ABC_KOTLIN_HOME` to the pinned compiler, and run the separately compiled consumer. Set `ABC_BCPROV_JAR` for an offline copy of the provider.

```sh
python -B src/internal/providers/xchacha/java/check.py --language kotlin
```

See the [XChaCha profiles](../README.md) for usage, security and evidence, the [shared vectors](../vectors.txt) for exact bytes, and the [XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) for the construction and published test cases.
