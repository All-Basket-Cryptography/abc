# X9.63 KDF with SHA-512

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

This X9.63 KDF profile evaluates SHA-512 over
`secret || BE32(i) || info`. The counter starts at 1 and the algorithm
concatenates 64-byte hash outputs. Truncate the last block to the requested length. [RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## API

| Input | Contract |
| --- | --- |
| Secret | Nonempty established key material. |
| Info | Exact bytes from the enclosing protocol. Empty is valid where the protocol permits it. |
| Output length | Bytes in `1..0x1fffffff`, subject to the language and caller allocation limits. |

## Applications and trade-offs

Use it when an agreed key establishment format specifies X9.63
derivation with SHA-512. The application supplies SharedInfo in the
format required by its protocol. [RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1)

The construction uses a single hash per block and places the
counter after the shared secret. Interoperability requires agreement on
the digest and the exact SharedInfo encoding. [RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
