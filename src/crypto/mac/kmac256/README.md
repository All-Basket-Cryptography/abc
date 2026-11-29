# KMAC256

[Message authentication](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

KMAC256 is a keyed cSHAKE construction with a 136-byte rate.
It absorbs the rate-padded encoded key followed by the message and
an encoding of the requested tag length in bits.
The cSHAKE function name is `KMAC`. [NIST SP 800-185 §4 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

## API

| Input or result | Contract |
| --- | --- |
| Key | Secret bytes. Use the key size and entropy required by the protocol. |
| Message | Exact protocol bytes to authenticate, including empty. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Requested tag bytes, including zero at the primitive level. Protocols must set a secure nonzero tag length. |

## Applications and trade-offs

Use it for shared-key message authentication where a protocol specifies
KMAC and its tag length. Compare the full expected tag in constant time.
The length field binds each tag size in the input framing. [NIST SP 800-185 §4 and 8.4 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

KMAC supports application-defined domain labels and variable-size results.
The effective strength depends on key entropy, the tag or output length, and
the security requirements of the enclosing protocol. [NIST SP 800-185 §8.4 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [KMACXOF256](../kmacxof256/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
