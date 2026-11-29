# Portable Rust GHASH and authentication gate refinement

[Verification tools](../README.md)

Charon extracts the portable Rust AES-256-GCM `seal_in_place` and
`open_in_place` call graphs with evaluated Rust constants.
The translator checks the dataflow inside `authenticate`, including AES
on the zero block, the two padded updates on the same GHASH state, the
length inputs, the tag-mask counter and the final tag computation. It
also checks the full and partial block paths in
`hash_padded`. The locked Cargo workspace uses no default features.
The runner performs two extractions and requires identical generated Lean
modules. It records the source inputs and both raw LLBC digests separately.
Local compiler paths can differ in the raw files.
[Rust source](../../../src/crypto/aead/aes256-gcm/impl/rust/src/lib.rs)
· [Toolchain pins](../probe/toolchain-candidate.json)

`translate.py` translates the scalar bodies of `multiply`, `hash_block`,
`pack_lengths`, `finish_tag` and `tags_match`. It validates types, the
Boolean loop shape, calls between these functions and the standard
`u128::wrapping_sub` call. Checked subtraction, multiplication and
shifts produce explicit guards in Lean. Storage annotations and fake
reads on the validated scalar locals have no effect on the translated
values. Unsupported statements, operands, projections and calls in
these scalar bodies fail validation. The trusted translation boundary
includes Charon and the Rust-to-Lean semantics in the translator.

The checked theorem `source_multiply_returns_nist` covers all pairs
of 128-bit values. It proves the extracted loop terminates within the
extracted 128-round bound, takes no panic branch and returns the
SP 800-38D Algorithm 1 result. The `hash_padded` validator traces the
input slice into `as_chunks::<16>`, each full block into its big-endian
decoder and state update, and the nonempty tail into the zero-filled
partial block. It checks that both paths write the updated word to the
same state. Lean proves the resulting block walk covers exactly the
zero-padded NIST transcript and composes it with the packed length word
and final tag-mask XOR. For byte lengths in
the SP 800-38D bit-length domain, the resulting tag word agrees with the
standard's padded transcript for every AAD, ciphertext, hash key and
tag mask. The extracted authentication program derives both AES values
from the same block provider. Lean proves that its result equals the
NIST GHASH word masked with the AES output at counter one.

The length guard translates both comparisons and their result branches.
The validator traces the lengths of the full AAD and payload slices into
that guard in both APIs, and checks that a rejection returns before AES
setup and any payload write. Lean verifies the exact limits and that a
payload length error takes precedence when both lengths exceed their limits.

The CTR checker traces `chunks_mut(16).enumerate()` to the index
cast and checked addition in `apply_payload` and checks the counter's use
in the call to `encrypt_counter`. It validates the nonce prefix and the
big-endian counter suffix copied into the same array passed to AES. It
traces the AES output through `zip` to each byte assignment in the
current chunk. Lean proves that every admitted payload byte uses the
expected counter from 2 through `0xffffffff` without truncation or
overflow. It proves the complete chunk and partial-chunk transform agrees
with NIST GCTR under the AES block contract. The compiler's evaluated
constants and Rust's array, slice, iterator and `Result` contracts
provide the corresponding source operations.

The open-path validator checks dataflow from `authenticate` and the full
received tag into the comparison, the comparison result into the branch,
and the complete mutable ciphertext slice into the accepted `apply_payload`
call. The failed branch returns `AuthenticationFailed` before that call.
Lean proves that the extracted XOR/zero comparison is equivalent to byte
equality on the entire tag. For any payload transformation, a mismatched
tag preserves ciphertext and a matching tag reaches the transformation.
The seal-path validator follows the input key into AES setup, checks that
CTR writes to the input buffer, and confirms that authentication reborrows
those ciphertext bytes before serializing its computed tag. The composed
seal and open theorems use the extracted CTR and GHASH block walk
to reach the corresponding NIST outcomes. Lean checks 34 results with
only `propext`, `Classical.choice` and `Quot.sound`.
[Proof source](GhashSourceRefinement.lean)
· [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

The runner also verifies which provider the locked GCM crate uses. It
checks that Cargo selects the replayed `abc-aes256` path and that the
LLBC calls refer to its `Aes256::new` and `Aes256::encrypt` with a borrowed
32-byte key and an in-place mutable 16-byte block. It reruns the AES
source proofs with the same compiler, Lean version and target, then
checks 12 linkage theorems. These proofs preserve big-endian byte order
between the GCM words and the column-major AES representation. They
prove both concrete API results, including ciphertext preservation on
wrong tags and round trips on admitted lengths. The AES and GCM source
models use the same verified AES key schedule and block encryption.
[Provider linkage](Aes256GcmSourceRefinement.lean) · [AES block source replay](../aes256/README.md)

The checker uses the standard library's functional contracts for slice
partitioning, iteration, copying, big-endian conversion and `black_box`.
The source proof covers functional behavior. Timing and compiler leakage
require separate evidence.
[Rust `black_box`](https://doc.rust-lang.org/core/hint/fn.black_box.html)
· [Rust slice `chunks_mut`](https://doc.rust-lang.org/std/primitive.slice.html#method.chunks_mut)
· [Rust slice `as_chunks`](https://doc.rust-lang.org/std/primitive.slice.html#method.as_chunks)
· [Rust iterator `enumerate`](https://doc.rust-lang.org/core/iter/trait.Iterator.html#method.enumerate)
[Composition model and scope](../../../src/crypto/aead/aes256-gcm/spec/README.md)

## Reproduce

Use Charon at `b104e24fea7d721b71e6c39fd70f26ff20bc0980`,
Rust `nightly-2026-08-18` and Lean 4.31.0. Run from the repository root
with the locked Cargo dependencies in the local cache. Charon and
Lean may be selected through `PATH` or via `--charon` and `--lean`.
The checked target is Windows x64 MSVC.

```sh
python -B tools/verification/aes256-gcm/check.py --check-mutant
cargo +1.92.0 test --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-aes256-gcm
```

The runner writes the two extracted models, an axiom audit and
`result.json` under `.abc/aes256-gcm-extraction/`. With `--check-mutant`,
it changes the reduction literal in one LLBC copy and requires Lean to
reject the round equality. A second mutation reverses the length word's
shift. Lean must reject the footer value computed from the 20-byte AAD
and 60-byte ciphertext in NIST GCM-AES256 example 5. Further controls
reverse tag comparison, swap the open branch destinations, reject the
largest valid payload length and start the CTR payload at the reserved
tag counter. The CTR controls also reverse the counter byte order and
replace the byte XOR with OR. The seal dataflow control makes both
authentication inputs refer to AAD. The LLBC validator rejects that
source mutation. Separate controls fill the unused GHASH tail bytes with
`0x01` and swap the two footer length inputs inside `authenticate`.
Lean rejects both mutations. The linked replay also rejects a changed
AES signature in LLBC and reversed AES input octets in Lean. The release
test checks rejection and ciphertext preservation for each of the 128
single-bit tag changes in example 5.
[NIST AES-GCM examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)
[Recorded Windows x64 proof and source digests](source-receipt-windows-x64.json)

## Windows x64 code generation

The Rust 1.92.0 release assembly for portable `open_in_place` reads both
64-bit halves of the received tag, byte-swaps them, XORs each with the
corresponding computed half, and ORs both results before the tag-dependent
branch. The branch skips the payload write on mismatch. The observed
comparison region has no `memcmp` call or branch on a partial comparison.
The emitted file had SHA-256
`9e7ddd90429a1240873133667bb2a38ab34860667cd5ea816ef776bb4f10d098`.
This inspection covers the recorded compiler, build and comparison region.
Other targets and effects such as memory erasure, speculation and timing
remain separate verification obligations.

```sh
cargo +1.92.0 rustc --release --locked --offline --manifest-path tools/build/rust/Cargo.toml -p abc-aes256-gcm --lib -- --emit=asm
```
