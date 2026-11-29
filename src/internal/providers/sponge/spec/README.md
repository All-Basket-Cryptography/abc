# Sponge specifications and proofs

[Profile guide](../README.md) · [Qualification report](../../../../../docs/plan/sponge-qualification.md#lean-model)

[`SpongeProfiles.lean`](SpongeProfiles.lean) defines byte-aligned SP 800-185,
RFC 9861 and SP 800-232 algorithms. The Keccak proof specializes the
existing bit-oriented round model to both 24 and 12 rounds. The Ascon proof
relates the word and bit presentations of the permutation, absorption and
squeezing. It also verifies the 32 S-box inputs and the two initial states
given in SP 800-232.

[`SpongeFrames.lean`](SpongeFrames.lean) proves that length prefixes and
trailers decode for all values in range. It then proves that the encoded
tuple uniquely determines its fields and that a positive fixed KMAC
output length selects a frame distinct from KMACXOF. The other framing
theorems cover padding, aligned chunks, output lengths and XOF prefixes.

Run Lean 4.31.0 from the repository root.

```sh
python -B src/internal/providers/sponge/spec/check.py
```

The driver checks the proofs and replays 137 known answers and 13 API
rejections through the model. Public language APIs replay the same
fixtures. Source-to-model refinement for each runtime, reductions for
the underlying hardness assumptions and leakage models for compiled
targets remain open.
[External vectors](../vectors.txt) · [Keccak bit model](../../../../crypto/hash/keccak-p1600/spec/KeccakRound.lean)
