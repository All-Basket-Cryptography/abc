# AES-256

[Algorithm guide / 演算法指南](../README.md) · [Implementations](../impl/README.md)

The portable Rust crate implements AES-256 key expansion and the forward and
inverse transformations of a 16-byte block. It computes the S-box with field
inversion and an affine map. Polynomial squaring spreads eight bits into a
16-bit word and reduces with two fixed folds. The Rust source uses a fixed
sequence of operations for each byte substitution.
[FIPS 197, May 2023 update](https://csrc.nist.gov/pubs/fips/197/final)

## Functional proof

The Lean specification uses column-major states, 60 expanded words and 15 round
keys. It implements the FIPS key-expansion recurrence and both 14-round block
transformations. The S-box and its inverse agree for every byte with Table 4 and
its inverse permutation. The inverse MixColumns proof connects the Rust parity
correction to the FIPS matrix and proves it inverts the forward matrix.
[FIPS 197, Sections 3.4 and 5.1–5.3](https://csrc.nist.gov/pubs/fips/197/final)

The source replay extracts the locked portable Rust crate with Charon and
interprets the bounded LLBC of the constructor and both in-place operations.
Lean proves the extracted key schedule, encryption and decryption agree with
the FIPS model for every 32-byte key and every 16-byte block. It also proves
decryption of the produced ciphertext recovers the original block. The
trusted boundary includes extraction, symbolic interpretation and modeled
standard-library operations. Compiler timing, machine code, key erasure and
other implementation languages are outside the functional proof's scope.
[Portable Rust source replay](../../../../../tools/verification/aes256/README.md)

Rust release tests independently exercise AES-256 known answers, all 256 byte
inversions and all 256 polynomial squares against multiplication.
[NIST block cipher verification resources](https://csrc.nist.gov/Projects/Cryptographic-Algorithm-Validation-Program/Block-Ciphers)
