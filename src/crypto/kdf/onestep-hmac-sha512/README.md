# One-Step KDF with HMAC-SHA-512

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

The One-Step KDF processes `BE32(i) || secret || info` using
HMAC-SHA-512 keyed by a salt.
It starts at counter 1 and concatenates 64-byte blocks.
Truncate the last block to the requested length. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## API

| Input | Contract |
| --- | --- |
| Secret | Nonempty established key material. |
| Info | Exact bytes from the enclosing protocol. Empty is valid where the protocol permits it. |
| Salt | HMAC key bytes. Empty selects an all-zero 128-byte salt. |
| Output length | Bytes in `1..0x1fffffff`, subject to the language and caller allocation limits. |

## Applications and trade-offs

Use it for protocol-defined derivation after key establishment.
Serialize parties, algorithm identifiers and purpose according to the
protocol's FixedInfo format. Keep the selected digest and
salt rules consistent between peers. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2)

The auxiliary HMAC takes an explicit salt. Match the protocol's salt
policy and use the default only where that policy permits it. Output cost
grows with the number of 64-byte blocks. [NIST SP 800-56C Rev. 2 §4](https://doi.org/10.6028/NIST.SP.800-56Cr2)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
