# AES mode extension proofs

[Extension profiles](../README.md) · [AES construction models](../../aes-modes/spec/README.md)

The 21 profiles combine seven mode choices with 128-, 192-, and 256-bit AES.
The proof runner checks one shared model per construction and replays concrete
AES vectors across all three key widths.

| Model | Checked properties |
| --- | --- |
| [CFB and OFB](AesFeedback.lean) | CFB-8 and full-block CFB-128 seal and open are inverse operations for arbitrary segment lists with the same IV. OFB is self-inverse and preserves all segment lengths up to one block. |
| [CBC ciphertext stealing](AesCts.lean) | The tail transform agrees with the padded CBC equation. The stolen ciphertext block and partial plaintext are recovered from the transmitted suffix. Parsing reverses each CS1, CS2, and CS3 tail encoding. Complete packets preserve length and opening recovers the input. The single-block CBC case and the bounds for computing the prefix and tail are checked separately. |
| [GMAC and concrete AES](AesGmac.lean) | The 96-bit nonce and full tag GMAC model authenticates exactly the empty-payload GCM transcript. Verification accepts precisely the computed tag. The executable AES primitive agrees with the concrete AES model for all three key widths and instantiates the CFB, OFB, and CBC-CTS inverses. |
| [Concrete vectors](AesExtensionVectors.lean) | The reference executes both directions for encryption profiles, checks the GMAC tags, exercises rejection cases, and verifies that changing a tag fails authentication. |

From the repository root, run the pinned Lean checker and concrete replay:

```sh
python -B src/internal/providers/aes-mode-extensions/spec/check.py
```

Use `--proofs-only` for theorem checking, or `--vectors PATH` for another
fixture file with the same five-column format. The default Lean replay
checks 119 cases across all 21 profiles. The 29 positive cases include
short CAVP cases, an actual 17-byte steal for each CTS profile, the six
RFC 3962 ciphertext-stealing lengths, and 0- and 16-byte GMAC inputs.
The other 90 cases exercise rejected key, IV, nonce, and input lengths.
The SDK runners execute the entire corpus. The checker rejects incomplete
proofs and audits the transitive axioms printed by Lean.

The theorems establish functional properties of the models. SDK source
refinement, custody of keys and IVs, compiler-level leakage, and
computational security require separate evidence. The CFB, OFB, and
CBC-CTS profiles provide confidentiality in their specified modes.
GMAC authenticates data under its nonce and key requirements.
[SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [CBC-CS addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final) · [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)
