# Rust X.509 SDK

[X.509 verification](../../README.md) · [Build setup](../../../../../tools/build/README.md)

Use `parse_certificate` for DER and `parse_certificate_pem` for the
`CERTIFICATE` PEM label. The SDK uses RustCrypto `x509-cert` 0.3.1 for the
ASN.1 structure and the existing ABC signature providers for verification.
It supports `no_std` with `alloc`. The parser's date provider supports
dates from 1970 onward. Validity bounds are inclusive Unix timestamps.
Apply input size limits when reading certificates from untrusted sources.
[RFC 7468 §5](https://www.rfc-editor.org/rfc/rfc7468.html#section-5)

```rust
use abc_x509::{Error, IssuerPublicKey, parse_certificate};

fn verify(der: &[u8], configured_issuer: &[u8; 65]) -> Result<(), Error> {
    let certificate = parse_certificate(der)?;
    certificate.verify_signature(IssuerPublicKey::P256(configured_issuer))
}
```

The `public_key_p256`, `public_key_p384`, `public_key_rsa`, and
`public_key_ed25519` methods extract keys from the subject SPKI. Treat that
metadata as untrusted until the calling protocol authenticates the source.

The tests use synthetic certificate pairs signed with PyCA cryptography
50.0.2 / OpenSSL 4.0.3. They cover DER and PEM, all six signature choices,
unsupported RSA-PSS, wrong keys, tampered signatures and signed fields,
and inconsistent or invalid `AlgorithmIdentifier` parameters.

```sh
cargo +1.92.0 test --locked --release --manifest-path src/support/x509/impl/rust/Cargo.toml
```
