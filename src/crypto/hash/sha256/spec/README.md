# SHA-256 specification and reference checks

[Algorithm guide / 演算法指南](../README.md) · [Implementations](../impl/README.md) · [Rust source refinement](../impl/rust/formal/README.md)

[The independent byte model](Sha256Spec.lean) follows FIPS 180-4 for SHA-256. It admits whole-byte inputs with a bit length below 2⁶⁴, pads to 512-bit blocks, expands the message schedule to 64 words, performs 64 rounds, and serializes the digest in big-endian order. [NIST FIPS 180-4 §§4–6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

- [CompressionRefinement.lean](CompressionRefinement.lean) connects a fixed-array compression model with the independent schedule and round definitions.
- [StreamingRefinement.lean](StreamingRefinement.lean) describes state behavior for arbitrary finite chunk traces, including rejection without changing the prior state.
- [Checks.lean](Checks.lean) and [known-answer vectors](vectors.json) exercise examples and edge conditions. Run the pinned Lean toolchain's model checks from the repository root:

```sh
python src/lean/check.py sha256
```

The source replay connects the specified portable Rust path to the model for one-shot and streaming inputs. Provider adapters, other languages, compiled timing, and artifact-level behavior each have distinct evidence. [Rust source replay](../impl/rust/formal/README.md) · [Assurance boundaries](../../../../../docs/security/trust-and-source-policy.md)

獨立 Lean 規格依 FIPS 180-4 定義位元組輸入、填補、壓縮與輸出。串流定理處理任意有限切分，以及拒絕更新時維持原狀態。要核對可攜式 Rust 原始碼，請另外執行來源抽取與證明。
