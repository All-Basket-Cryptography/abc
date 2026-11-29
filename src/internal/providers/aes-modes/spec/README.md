# AES construction proofs

[Profile catalog](../README.md) · [Qualification](../../../../../docs/plan/aes-modes-qualification.md)

Run the Lean 4.31.0 checker from the repository root.

```sh
python -B src/internal/providers/aes-modes/spec/check.py
```

| Model | Kernel-checked properties |
| --- | --- |
| [CBC, CTR and XTS](AesStorageModes.lean) | CBC opening and sealing are inverses on arbitrary block lists. CTR uses distinct counters within the admitted range, preserves partial-block length and reverses with the same counter sequence. XTS preserves length and reverses full blocks and ciphertext stealing under the stated permutation assumptions. |
| [CMAC and SIV](AesAuthentication.lean) | CMAC chaining composes across a prefix and suffix. Partial input uses a recoverable 16-byte padding format with the second subkey. SIV clears the specified counter bits, reverses sealing, and opens only when the recovered plaintext recomputes the tag. |
| [KW](AesWrap.lean) | Each key-wrap step, an arbitrary visit and the complete forward round schedule reverse under the inverse block permutation. The admitted counter sequence fits in 64 bits. |
| [KWP](AesWrapPadding.lean) | Padded lengths, packet bounds and message-length representation fit the specified widths. The fixed seven-byte padding check and mask agree with the full padding predicate. |

These constructions are modeled over byte arrays, word arithmetic and abstract
block or MAC primitives. Their statements apply across the listed key sizes.
The checker rejects incomplete proofs and audits the printed transitive axiom
closures. Provider conformance is checked separately with published and
supplemental vectors. Source-to-model correspondence, computational security
reductions and side-channel behavior remain separate research obligations.
