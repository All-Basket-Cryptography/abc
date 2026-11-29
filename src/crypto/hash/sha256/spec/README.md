# SHA-256 specification and reference checks

[Algorithm guide](../README.md) · [Implementations](../impl/README.md) · [Rust source refinement](../impl/rust/formal/README.md)

[The independent byte model](Sha256Spec.lean) follows FIPS 180-4 for SHA-256. It admits whole-byte inputs with a bit length below 2⁶⁴, pads to 512-bit blocks, expands the message schedule to 64 words, performs 64 rounds, and serializes the digest in big-endian order. [NIST FIPS 180-4 §§4–6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

- [CompressionRefinement.lean](CompressionRefinement.lean) connects a fixed-array compression model with the independent schedule and round definitions.
- [StreamingRefinement.lean](StreamingRefinement.lean) describes state behavior for arbitrary finite chunk traces, including rejection without changing the prior state.
- [Checks.lean](Checks.lean) and [known-answer vectors](vectors.json) exercise examples and edge conditions. Run the pinned Lean toolchain's model checks from the repository root:

```sh
python src/lean/check.py sha256
```

The source replay connects the specified portable Rust path to the model for one-shot and streaming inputs. Provider adapters, other languages, compiled timing, and artifact-level behavior each have distinct evidence. [Rust source replay](../impl/rust/formal/README.md) · [Assurance boundaries](../../../../../docs/security/trust-and-source-policy.md)
