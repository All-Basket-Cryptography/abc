# Counter KBKDF with HMAC-SHA-512

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

This byte profile derives key bytes by evaluating HMAC-SHA-512 over
`BE32(i) || fixedInfo` with the input key. The counter starts at 1 and
each block contributes up to 64 bytes. Truncate the last block to the requested length. [NIST SP 800-108r1-upd1 §4.1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## API

| Input | Contract |
| --- | --- |
| Key | Nonempty secret PRF key. The protocol sets its entropy and length requirements. |
| Fixed information | Opaque protocol bytes. The caller encodes the label, context, and intended output length where required. |
| Output length | Bytes in `1..0x1fffffff`, subject to the language and caller allocation limits. |

## Applications and trade-offs

Use it to derive service, device or session subkeys from an existing
shared key when the protocol specifies counter-mode HMAC. Use the
protocol's injective framing for label, context and output length. This
entry point prepends the counter to the supplied byte string. [NIST SP 800-108r1-upd1 §4.1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1)

Each HMAC block can be evaluated independently. Different output
requests with the same fixed information share a prefix. Bind length in
fixed information for protocols that require distinct keys by size. [NIST SP 800-108r1-upd1 §4.1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
