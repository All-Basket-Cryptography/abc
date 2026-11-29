# One-Step KDF with SHA-384

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

The One-Step KDF processes `BE32(i) || secret || info` using
SHA-384.
It starts at counter 1 and concatenates 48-byte blocks.
Truncate the last block to the requested length. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## API

| Input | Contract |
| --- | --- |
| Secret | Nonempty established key material. |
| Info | Exact bytes from the enclosing protocol. Empty is valid where the protocol permits it. |
| Output length | Bytes in `1..0x1fffffff`, subject to the language and caller allocation limits. |

## Applications and trade-offs

Use it for protocol-defined derivation after key establishment.
Serialize parties, algorithm identifiers and purpose according to the
protocol's FixedInfo format. Keep the selected digest and
counter placement consistent between peers. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2)

The hash-based construction uses one hash invocation per 48-byte
block. FixedInfo controls context separation; its encoding and
semantic fields belong to the protocol. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
