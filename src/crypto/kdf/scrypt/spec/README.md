# scrypt

The portable Rust implementation composes RFC 7914's PBKDF2-HMAC-SHA-256,
Salsa20/8, BlockMix and ROMix. The caller supplies the memory for the
initial parallel lanes, one reusable ROMix table and temporary BlockMix
storage. Parameter and workspace sizing use checked arithmetic and reject
totals larger than the maximum representable Rust slice.
[RFC 7914 §§ 2–6](https://www.rfc-editor.org/rfc/rfc7914.html#section-2)

The tested profile includes admissible positive `r` and `p`, a power-of-two
`N > 1`, and the RFC's output and parallelization bounds. Target integer
size and supplied workspace can further restrict admissible inputs.
ROMix uses data-dependent memory accesses. Callers own workspace erasure,
resource limits and password policy. This core remains a research
implementation with no production approval.

Rust reproduces two RFC known-answer vectors, including sixteen parallel
lanes, and checks invalid sizes and workspace preservation. The
`python -B src/crypto/kdf/scrypt/spec/verify.py` command compares 144 cases
with Python's OpenSSL implementation, covering cost, block size, parallel
lane count and output boundaries. Lean checks the BlockMix permutation and
table bounds. [Bounds](ScryptBounds.lean) · [RFC 7914 § 12](https://www.rfc-editor.org/rfc/rfc7914.html#section-12)

## ROMix and construction model

The Lean model checks both ROMix passes. Row `j` in the filled table
equals the input after `j` BlockMix applications. The corresponding
fixed-width slice in a byte workspace selects that same row. The
second pass uses a lower-64-bit little-endian load, a pointer-width
cast and a mask. Lean proves that the resulting index is the RFC
Integerify value modulo `N` for every power-of-two cost covered by
both widths. The construction theorem applies this equality to each
lane between the two PBKDF2 calls.
[Functional model](ScryptFunctional.lean) · [RFC 7914 §§ 4–6](https://www.rfc-editor.org/rfc/rfc7914.html#section-4)

The construction theorem takes a Salsa20/8 block contract and the
PBKDF2-HMAC-SHA-256 output contract for one iteration. It checks
functional composition for successful primitive calls. Source-level
correspondence, failed calls, workspace erasure and target leakage
remain separate obligations.

```sh
python -B src/lean/check.py scrypt
```

Lean 4.31.0 audits the seven theorem statements with standard Lean axioms.

## Alternating ROMix buffers

Each BlockMix reads one lane and writes the reordered blocks to the other
buffer. ROMix exchanges the roles after each BlockMix. There are `N` steps
in the table-fill pass and `N` steps in the lookup pass. For each admissible
cost, both passes end with the current value in the original lane. The
Lean model proves the correspondence of the stored rows, the lookup pass,
and the result in that original lane. The construction theorem composes
this result with the existing Salsa20/8 and PBKDF2 contracts.
[Alternating-buffer model](ScryptAlternating.lean)

C, C++, Go, JavaScript, Python, Rust and TypeScript now use this pattern.
C#, Java, Kotlin and Swift already used it. The change in the seven
implementations removes `2*N*p` full-lane copies per derivation, equivalent
to `256*N*r*p` bytes of explicit copy destinations. The ROMix table still
uses the same space and data-dependent lookups. The proof covers the model
and the portable implementations are checked by vectors and differential
tests. Traffic and elapsed time depend on the target and workload.
[RFC 7914 § 5](https://www.rfc-editor.org/rfc/rfc7914.html#section-5)

Colin Percival, *Stronger Key Derivation via Sequential Memory-Hard
Functions*, 2009, gives the motivation and formal cost model for ROMix.
[Original paper](https://www.tarsnap.com/scrypt/scrypt.pdf)

## Rust BlockMix and Salsa20/8 source refinement

The pinned Charon replay extracts the active `block_mix`, `salsa8` and
`salsa_quarter` functions. The lowering checks the concrete range and array operations and
emits the double round, number of iterations, and feed-forward operations
from that extraction. Lean proves the equality with the RFC core for all
16 input words, then applies it to every 64-byte input under the model's
little-endian byte encoding. The BlockMix lowering symbolically replays
the outer iteration, tracking every seed load, XOR, Salsa call and byte
store. Lean checks the iteration count, seed position, byte values and
write offsets. For a lane of length `128*r` with positive `r` and a
temporary buffer of the same length, it proves that the unique writes
cover every slot and that the stored bytes equal RFC 7914 BlockMix.
[RFC 7914 §§ 3–4](https://www.rfc-editor.org/rfc/rfc7914.html#section-3) · [The Salsa20 family](https://cr.yp.to/snuffle/salsafamily-20071225.pdf) · [Salsa20/8 proof](ScryptSalsaSource.lean) · [BlockMix proof](ScryptBlockMixSource.lean)

```sh
python -B -m tools.verification.scrypt.check --negative-controls
```

The runner checks deterministic regeneration with the pinned x86-64 Charon,
Rust and Lean toolchains. Its negative controls include separately recompiled
changes to a Salsa rotation and iteration count, the BlockMix destination and
endianness, the ROMix walk, and the PBKDF2 iteration count.

## Rust ROMix and public derivation

The ROMix proof connects the two actual Rust loops to RFC 7914 §5. It checks
that each table row captures the current lane before BlockMix, reads the low
64 bits of Integerify in little-endian order, bounds the masked table lookup,
and restores the final value to the caller's original lane. The model tracks
the physical lane, table, and scratch separately. The proof preserves their
lengths across both loops, allowing the next lane to reuse the same table and
scratch storage. [RFC 7914 §5](https://www.rfc-editor.org/rfc/rfc7914.html#section-5) · [ROMix proof](ScryptRomixSource.lean)

The public `derive` replay follows the actual output and workspace checks,
the two workspace splits, both PBKDF2 calls, and the loop that visits
consecutive complete lanes. It checks both iteration counts and verifies the
argument roles and propagation of provider errors. Lean proves that an
output length of zero or above the RFC maximum is rejected before the
workspace check, and that valid output lengths with insufficient workspace
are rejected. The successful path applies the ROMix result to each lane
and derives the requested bytes under the RFC PBKDF2-HMAC-SHA256 provider
contract. [RFC 7914 §6](https://www.rfc-editor.org/rfc/rfc7914.html#section-6) · [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) · [Derivation proof](ScryptDeriveSource.lean)

The proof uses the x86-64 Rust slice and integer models, the restricted LLBC
translation, the layout equations for a valid `Parameters` value, and
successful PBKDF2 calls with their specified outputs. The implementation of
`Parameters::new`, PBKDF2's internal source correspondence and error-side
effects, compiler and hardware leakage, and workspace erasure have separate
verification obligations. [RFC 7914 security considerations](https://www.rfc-editor.org/rfc/rfc7914.html#section-14) · [Windows source replay](../../../../../tools/verification/scrypt/source-receipt-windows-x64.json)
