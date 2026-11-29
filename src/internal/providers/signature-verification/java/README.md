# Java signature verification

[Provider guide](../README.md) · [Signature SDKs](../../../../crypto/signature/README.md) · [Kotlin](../kotlin/README.md)

The algorithm directories expose individual Java classes under
`org.allbasket.abc.algorithms`. Their static `verify(publicKey, message, signature)`
methods consume `byte[]` inputs and return a boolean. Kotlin uses the same JVM
core through its own wrappers.

This core uses Bouncy Castle 1.87 for SHA-2, RSA-PSS and ECDSA. It verifies
RSA PKCS #1 v1.5 using the JDK's public modular exponentiation and a complete
reconstruction of the expected DER block. The verifier pins every profile's
algorithm, key width and signature encoding. [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) · [Bouncy Castle Java API](https://www.bouncycastle.org/documentation/documentation-java/)

With JDK 17 and `ABC_BCPROV_JAR` pointing to `bcprov-jdk18on-1.87.jar`, build
and run an independent Java consumer from the repository root.

```sh
python -B src/internal/providers/signature-verification/java/check.py --language java
python -B src/internal/providers/signature-verification/java/check.py --language java --bench
```

The benchmark includes message hashing, public-key handling and verification
for each call. It uses 16-, 256- and 4,096-byte signed messages from the
[public corpus](../vectors.txt).
