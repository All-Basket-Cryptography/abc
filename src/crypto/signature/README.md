# Digital signatures

[Cryptography catalog](../README.md)

A signature binds exact message bytes to a signing key and permits public
verification. Artifact signing, identity assertions and protocol handshakes
also need an authenticated association between the verification key and
its owner. Key provenance, revocation, encoding and the application domain
remain part of the enclosing system.

The [X.509 utility](../../support/x509/README.md) parses a certificate
and verifies its signature using a caller-supplied issuer public key.

The [EIP-191 utility](../../support/eip191/impl/rust/README.md) checks which Ethereum
address signed a personal message.

| Profile | Interface and selection |
| --- | --- |
| [Pure Ed25519](ed25519/README.md) | 32-byte public key and 64-byte signature. Choose when the protocol requires Pure Ed25519 and supports ABC's strict verification policy. |
| [Deterministic ECDSA P-256/SHA-256](ecdsa-p256-sha256/README.md) | SEC 1 public point and a 64-byte fixed-width signature. Match the protocol's DER or raw representation and S policy explicitly. |
| [secp256k1 public-key recovery](secp256k1-recovery/README.md) | Recover an uncompressed SEC 1 point from a 32-byte digest, two ECDSA scalars and a recovery ID. |
| [Pure deterministic ML-DSA-65](ml-dsa-65/README.md) | FIPS 204 post-quantum signature with a 1,952-byte public key, 3,309-byte signature and an optional context. Check record and certificate size budgets. |

## Public verification profiles

These SDKs take the public modulus or uncompressed elliptic curve point,
the raw message and a fixed-width signature. Use the exact tuple named
by your protocol. [Provider setup and input formats](../../internal/providers/signature-verification/README.md) · [Proofs and measurements](../../../docs/plan/signature-verification-qualification.md)

The [RSA PKCS #1 v1.5 verification SDK](rsa-pkcs1-v1-5/README.md) accepts public
keys from 2048 to 4096 bits and the SHA-2 digest chosen by the protocol.

| Profile | Parameter set |
| --- | --- |
| [`rsa2048-pkcs1-sha256`](rsa2048-pkcs1-sha256/README.md) | RSA-2048 PKCS #1 v1.5 with SHA-256 |
| [`rsa2048-pkcs1-sha384`](rsa2048-pkcs1-sha384/README.md) | RSA-2048 PKCS #1 v1.5 with SHA-384 |
| [`rsa2048-pkcs1-sha512`](rsa2048-pkcs1-sha512/README.md) | RSA-2048 PKCS #1 v1.5 with SHA-512 |
| [`rsa2048-pss-sha256`](rsa2048-pss-sha256/README.md) | RSA-2048 PSS with SHA-256 |
| [`rsa2048-pss-sha384`](rsa2048-pss-sha384/README.md) | RSA-2048 PSS with SHA-384 |
| [`rsa2048-pss-sha512`](rsa2048-pss-sha512/README.md) | RSA-2048 PSS with SHA-512 |
| [`rsa3072-pkcs1-sha256`](rsa3072-pkcs1-sha256/README.md) | RSA-3072 PKCS #1 v1.5 with SHA-256 |
| [`rsa3072-pkcs1-sha384`](rsa3072-pkcs1-sha384/README.md) | RSA-3072 PKCS #1 v1.5 with SHA-384 |
| [`rsa3072-pkcs1-sha512`](rsa3072-pkcs1-sha512/README.md) | RSA-3072 PKCS #1 v1.5 with SHA-512 |
| [`rsa3072-pss-sha256`](rsa3072-pss-sha256/README.md) | RSA-3072 PSS with SHA-256 |
| [`rsa3072-pss-sha384`](rsa3072-pss-sha384/README.md) | RSA-3072 PSS with SHA-384 |
| [`rsa3072-pss-sha512`](rsa3072-pss-sha512/README.md) | RSA-3072 PSS with SHA-512 |
| [`rsa4096-pkcs1-sha256`](rsa4096-pkcs1-sha256/README.md) | RSA-4096 PKCS #1 v1.5 with SHA-256 |
| [`rsa4096-pss-sha512`](rsa4096-pss-sha512/README.md) | RSA-4096 PSS with SHA-512 |
| [`ecdsa-p384-sha256`](ecdsa-p384-sha256/README.md) | ECDSA P-384 with SHA-256 |
| [`ecdsa-p384-sha384`](ecdsa-p384-sha384/README.md) | ECDSA P-384 with SHA-384 |
| [`ecdsa-p384-sha512`](ecdsa-p384-sha512/README.md) | ECDSA P-384 with SHA-512 |
| [`ecdsa-p521-sha512`](ecdsa-p521-sha512/README.md) | ECDSA P-521 with SHA-512 |
| [`ecdsa-secp256k1-sha256`](ecdsa-secp256k1-sha256/README.md) | ECDSA secp256k1 with SHA-256 |
| [`ecdsa-p256-sha384`](ecdsa-p256-sha384/README.md) | ECDSA P-256 with SHA-384 |

Where multiple suites are possible, the protocol or signed envelope
should bind the selected algorithm and message interpretation. Use each
SDK's conformance evidence for key import, strict decoding, negative
tests and runtime scope. Benchmarks distinguish signing, verification,
message size and key import. [Qualification matrix](../../../docs/plan/multi-language-qualification.md) · [Benchmark guide](../../../tools/benchmarks/README.md)
