# Portable Rust AES-256 source refinement

[Verification tools](../README.md)

Charon extracts the locked portable AES-256 crate. The translator emits Lean
from the `mul_x`, `square` and `mix_column` LLBC bodies. It checks fixed-width
operation types, constant shift bounds, byte casts and the four column reads
and final array write. The trusted library operations are standard unsigned
wrapping subtraction, byte widening and fixed-array indexing.

Lean proves that the extracted multiplication by `x` matches the AES field
reduction for all 256 bytes. It proves that the extracted square equals field
multiplication by the same byte. The MixColumns theorem compares all four
output bytes with the FIPS matrix for arbitrary input bytes. Its proof uses
linearity and XOR identities. [FIPS 197, Sections 4.2 and 5.1.3](https://csrc.nist.gov/pubs/fips/197/final)

```sh
python -B tools/verification/aes256/check.py --check-mutants
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-aes256
```

The same pinned extraction also interprets the finite normal paths of Rust
`Aes256::new`, `encrypt` and `decrypt` over symbolic bytes. The interpreter
executes the actual bounded range, array and slice operations, checks index
bounds and compares the full output terms with the emitted key expansion and
round compositions. The byte multiplication, inversion, S-boxes and both
ShiftRows directions emit terms from their LLBC bodies. MixColumns uses the
field proof above. The complete refinement theorems quantify over every
32-byte key and every 16-byte block, including the in-place write for both
directions. Lean also proves decryption after encryption returns the input.
[FIPS 197, Sections 5.1–5.3](https://csrc.nist.gov/pubs/fips/197/final)

The trusted boundary includes the pinned Rust-to-LLBC extraction, the Python
interpreter and symbolic comparison, and its standard library models for
iterators, reference and array operations, and big-endian words. Lean checks
the generated model against the FIPS model. Compiler-level timing, machine
code, erasure and Rust provenance semantics are outside this functional scope.

The runner requires both extractions to produce identical Lean terms and
audits theorem axioms. The field controls change reduction, the square's
spread mask and MixColumns output order. Four additional controls extract
real Rust changes. Lean rejects the changed S-box constant. Symbolic replay
rejects the changed schedule Rcon, encryption direction and decryption
parity wiring. The block receipt records the Windows x64 MSVC replay.
[Complete replay](block-source-receipt-windows-x64.json) · [Earlier field replay](source-receipt-windows-x64.json)
