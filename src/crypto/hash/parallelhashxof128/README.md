# ParallelHashXOF128

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

ParallelHashXOF128 divides input into blocks of a caller-selected byte width.
Each leaf produces a 32-byte SHAKE128 chaining value. The root feeds
the encoded width, ordered chaining values, block count and
an encoded zero marker to cSHAKE with the
function name `ParallelHash`. [NIST SP 800-185 §6.3 and Appendix A (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

## API

| Input or result | Contract |
| --- | --- |
| Message | Byte string, including empty. |
| Block size | Positive byte count per leaf. The final leaf may be shorter. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Requested bytes, including zero. |

## Applications and trade-offs

Use it for large objects or protocol-defined chunked hashing. Include the
block size and output length in the algorithm parameters so consumers can
replay the result. [NIST SP 800-185 §6.2–6.3 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Independent leaves admit parallel work. Additional leaf and root hashing
can cost more on small workloads. The API computes the canonical tree in
leaf order; implementations may schedule independent leaf work differently.
Matching message, width and customization give prefix-related output lengths. [NIST SP 800-185 §6 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [ParallelHash128](../parallelhash128/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/ParallelHashXOF_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
