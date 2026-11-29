# cSHAKE256

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

cSHAKE256 is a customizable SHAKE function with a 136-byte rate and the
24-round Keccak-p[1600] permutation. The customized path absorbs a padded
encoding of the function name and customization before the message. Two empty
strings select the FIPS 202 SHAKE256 output for the same message and length.
[NIST SP 800-185 §3 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)

## API

| Input or result | Contract |
| --- | --- |
| Message | Byte string, including empty. |
| Function name | Empty for ordinary cSHAKE use. NIST-defined constructions specify their own name. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Requested bytes, including zero. |

## Applications and trade-offs

Use it for protocol-defined domain separation, such as hashing public-key
fingerprints and transcript commitments with distinct customization strings.
Bind the exact customization and output length in the protocol. [NIST SP 800-185 §3.4–3.5 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

The customization prefix preserves a reusable message format across
domains. It adds setup for customized short messages. The requested output
size governs work after absorption and contributes to the effective security
strength. [NIST SP 800-185 §8.2 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [SHAKE256](../shake256/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/cSHAKE_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
