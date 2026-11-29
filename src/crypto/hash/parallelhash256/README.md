# ParallelHash256

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

ParallelHash256 divides input into blocks of a caller-selected byte width.
Each leaf produces a 64-byte SHAKE256 chaining value. The root feeds
the encoded width, ordered chaining values, block count and
the encoded output length to cSHAKE with the
function name `ParallelHash`. [NIST SP 800-185 §6 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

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
The root frame binds the requested output size. [NIST SP 800-185 §6 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [ParallelHashXOF256](../parallelhashxof256/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/ParallelHash_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
