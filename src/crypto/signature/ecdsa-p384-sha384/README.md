# ECDSA-P384-SHA384

[Signature profiles](../README.md) · [SDKs](impl/README.md) · [Qualification](../../../../docs/plan/signature-verification-qualification.md)

The SEC 1 key uses an uncompressed 0x04 prefix and two fixed 48-byte coordinates. The signature is a concatenation of the two 48-byte, big-endian ECDSA scalars.

This raw signature profile accepts either valid S form. An enclosing protocol may require canonical low-S or convert a different wire encoding. The API takes raw message bytes and reports whether verification succeeds. Select the pinned algorithm and expected key from the consuming protocol.

The Rust SDK provides `verify_der` for canonical ASN.1 DER signatures
and `verify` for fixed-width raw signatures.

[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) · [SEC 1](https://www.secg.org/sec1-v2.pdf) · [Benchmarks and evidence](../../../../docs/plan/signature-verification-qualification.md#benchmarks)
