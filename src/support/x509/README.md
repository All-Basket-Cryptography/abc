# X.509 certificates

[Cryptographic utilities](../README.md) · [Rust SDK](impl/rust/README.md)

`abc-x509` parses single DER or PEM certificates, exposes certificate
metadata and public keys, and verifies the certificate signature with a
caller-supplied issuer public key. Verification uses the original encoded
`TBSCertificate` and requires matching inner and outer algorithm identifiers.
[RFC 5280 §4.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1)

| Signature | Issuer public key |
| --- | --- |
| ECDSA with SHA-256 | P-256, uncompressed SEC 1 |
| ECDSA with SHA-384 | P-384, uncompressed SEC 1 |
| RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 | Unsigned big-endian RSA integers, 2048–4096-bit modulus and exponent 65537 |
| Ed25519 | 32-byte raw public key |

Supply the expected issuer public key from the calling protocol's trust
configuration. Signature success authenticates the signed bytes under that
key. The caller applies trust anchors, certification path rules, time,
revocation, name matching and key usage policy.
[RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6)

ECDSA and Ed25519 identifiers require absent parameters. RSA PKCS #1 v1.5
signature identifiers accept absent or `NULL` parameters when both copies
agree. Other signature algorithms fail verification.
[RFC 5758 §3.2](https://www.rfc-editor.org/rfc/rfc5758.html#section-3.2) · [RFC 8410 §6](https://www.rfc-editor.org/rfc/rfc8410.html#section-6) · [RFC 4055 §5](https://www.rfc-editor.org/rfc/rfc4055.html#section-5)
