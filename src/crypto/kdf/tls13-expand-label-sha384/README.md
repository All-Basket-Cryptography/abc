# TLS 1.3 HKDF-Expand-Label with SHA-384

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

This TLS 1.3 operation expands an existing 48-byte secret using
HKDF-Expand with HMAC-SHA-384. It encodes the requested length as BE16,
then the byte-counted `tls13 ` prefix and label, then the byte-counted
context. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) · [RFC 5869 §2.3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3)

## API

| Input | Contract |
| --- | --- |
| Secret | Exactly 48 bytes from the TLS key schedule. |
| Label | 1 to 249 bytes before the SDK adds the `tls13 ` prefix. |
| Context | 0 to 255 bytes. The protocol defines the bytes, such as a transcript hash. |
| Output length | 1 to 12240 bytes (255 48-byte HKDF blocks). |

## Applications and trade-offs

Use it for protocol-specified TLS 1.3 key-schedule expansion or a
related construction that invokes HKDF-Expand-Label. Pass the established
secret and the unprefixed label exactly as specified. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) · [QUIC example](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-A.1)

The encoded length, label and context bind the requested purpose.
The HMAC chain consumes the previous block at each step, so blocks for
one expansion execute in order. HKDF extraction occurs separately in
the surrounding key schedule. [RFC 5869 §2.3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
