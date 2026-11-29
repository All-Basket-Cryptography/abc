# RSA3072-PSS-SHA256

[Signature profiles](../README.md) · [SDKs](impl/README.md) · [Qualification](../../../../docs/plan/signature-verification-qualification.md)

The key is a 384-byte, big-endian, odd modulus with its top bit set. The implicit exponent is 65537. The signature has the same byte width as the modulus.

Use RSASSA-PSS with MGF1 using the message hash and a salt of exactly one digest width. The API takes raw message bytes and reports whether verification succeeds. Select the pinned algorithm and expected key from the consuming protocol.

[RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) · [Benchmarks and evidence](../../../../docs/plan/signature-verification-qualification.md#benchmarks)
