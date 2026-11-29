# KBKDF with KMAC128

[KDF directory](../README.md) · [Language SDKs](impl/README.md) · [Key derivation portfolio](../../../internal/providers/key-derivation/README.md#profiles)

This KMAC128 profile uses the input key as KMAC's key, context
as its message, and the label as its customization string. It requests a
fixed-length KMAC result, which encodes the requested bit length.
[NIST SP 800-108r1-upd1 §4.4](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) · [NIST SP 800-185 §4](https://csrc.nist.gov/pubs/sp/800/185/final)

## API

| Input | Contract |
| --- | --- |
| Key | At least 16 secret bytes. Choose key entropy according to the protocol. |
| Label | Exact protocol-defined customization bytes. |
| Context | Exact protocol-defined message bytes. |
| Output length | Bytes in `1..0x1fffffff`, subject to the language and caller allocation limits. |

## Applications and trade-offs

Use it when a protocol specifies KMAC-based derivation from an
existing secret PRF key. Encode the label and context consistently and
use distinct protocol purposes for different keys. [NIST SP 800-108r1-upd1 §4.4](https://doi.org/10.6028/NIST.SP.800-108r1-upd1)

KMAC includes a customizable label and absorbs the
requested length as part of its input framing. The sponge directly emits
the derived result; work depends on key, context and output lengths.
[KMAC128 primitive](../../mac/kmac128/README.md)

## Evidence

The shared fixture exercises this entry point. The qualification report
documents vector provenance, the Lean model and how to reproduce the
performance measurements.
[Shared fixture](../../../internal/providers/key-derivation/vectors.txt) · [Verification](../../../../docs/plan/key-derivation-qualification.md#verification) · [Benchmarks](../../../../docs/plan/key-derivation-qualification.md#benchmarks)
