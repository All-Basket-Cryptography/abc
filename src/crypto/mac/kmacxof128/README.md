# KMACXOF128

[Message authentication](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

KMACXOF128 is a keyed cSHAKE construction with a 168-byte rate.
It absorbs the rate-padded encoded key followed by the message and
an encoded zero marker for extendable output.
The cSHAKE function name is `KMAC`. [NIST SP 800-185 §4.3 and Appendix A (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

## API

| Input or result | Contract |
| --- | --- |
| Key | Secret bytes. Use the key size and entropy required by the protocol. |
| Message | Exact protocol bytes to authenticate, including empty. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Requested bytes, including zero. Protocols still require an explicit, secure tag or output length. |

## Applications and trade-offs

Use it as a protocol-defined keyed XOF or PRF with explicit purpose
separation. With the same key, message and customization, shorter outputs
are prefixes of longer ones. Distinct protocol roles need their own inputs or
customization. [NIST SP 800-185 §4.3 and 8 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

KMAC supports application-defined domain labels and variable-size results.
The effective strength depends on key entropy, the tag or output length, and
the security requirements of the enclosing protocol. [NIST SP 800-185 §8.4 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [KMAC128](../kmac128/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMACXOF_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
