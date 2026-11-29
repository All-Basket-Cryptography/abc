# Interoperability proofs

[Profiles](../README.md) · [Qualification](../../../../../docs/plan/interop-qualification.md)

Run the checks with Lean 4.31.0 from the checkout root.

```sh
python -B src/internal/providers/interop/spec/check.py
```

| Definition | Kernel-checked properties and replay |
| --- | --- |
| [SHA-1 and SM3](InteropDigests.lean) | Block-aligned padding, preservation of the message prefix, valid schedule lookbacks, and exact digest widths. Independent executable models replay published examples. |
| [RIPEMD-160](Ripemd160.lean) | Independent executable two-line compression and published known answers. See the declarations for schedule, padding and width properties. |
| [Legacy Keccak](LegacyKeccak.lean) · [Concrete sponge](Keccak256Reference.lean) | The 136-byte framing, exact rate edges, distinct SHA-3 and legacy domain encodings, and the specialization to the 24-round sponge with a 32-byte digest. The model replays every Keccak-256 fixture. |
| [HOTP and TOTP](InteroperableOtp.lean) | Safe HMAC offset for 20-, 32- and 64-byte tags, 31-bit masking, exact ASCII width and leading zeros, big-endian counter framing, and the 30-second time-step relation. |
| [HMAC, HKDF and PBKDF2](InteroperableKdf.lean) | Correct key normalization and prehashing, HKDF length and 8-bit counter bounds, and PBKDF2 32-bit block counting, U-chain recurrence, and output length. |

The replay reports transitive axioms and treats unfinished proofs as errors.
Provider implementations are exercised by separate public conformance
lanes. HMAC and KDF construction properties use a digest or PRF model
interface. Source correspondence and target-specific leakage evidence are
separate obligations.
