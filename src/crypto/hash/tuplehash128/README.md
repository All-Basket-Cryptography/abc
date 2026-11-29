# TupleHash128

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

TupleHash128 hashes an ordered sequence of byte strings with a
168-byte Keccak rate. It length-encodes each item before concatenation and
uses the cSHAKE function name `TupleHash`. The trailer encodes
the requested digest length in bits.
[NIST SP 800-185 §5 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

## API

| Input or result | Contract |
| --- | --- |
| Tuple | Ordered list of byte strings. An empty list and a list containing one empty item have distinct encodings. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Requested bytes, including zero. |

## Applications and trade-offs

Use it for protocols that bind structured fields, such as a transcript
consisting of names, contexts and byte payloads. Match the order and
serialization of fields across implementations. [NIST SP 800-185 §5.1–5.3 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Length framing preserves field boundaries and adds a small prefix per
item. The output-size trailer binds the chosen digest size to the input.
Treat both output size and item ordering as protocol parameters. [NIST SP 800-185 §5.3 (December 2016)](https://csrc.nist.gov/pubs/sp/800/185/final)

Related profile. [TupleHashXOF128](../tuplehashxof128/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [NIST examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/TupleHash_samples.pdf) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
