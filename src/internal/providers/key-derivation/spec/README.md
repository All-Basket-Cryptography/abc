# Byte-oriented KDF specification

[KDF profiles](../README.md) · [Public vectors](../vectors.txt)

The Lean model covers all 20 profiles. Its composition theorems quantify over
hash, HMAC, and KMAC primitives with their specified output widths.
[Composition model](KeyDerivation.lean)

- Successful derivation returns exactly the requested number of bytes.
- Counter-mode HMAC, One-Step hash, One-Step HMAC, and X9.63 use a one-based
  32-bit big-endian block counter. The admitted output range keeps all counters
  representable. For unchanged inputs, the shorter result is a prefix of the
  longer result. Counter-mode HMAC treats `fixedInfo` as part of those inputs.
- TLS Expand-Label can recover the requested output length, label, and context
  from its canonical byte encoding. The derivation feeds the previous full
  block into HMAC and uses one-byte counters up to 255. Different lengths
  produce different TLS label frames.
- The KMAC profiles enforce their minimum key lengths and delegate with the
  label as customization, the context as input, and the requested fixed output
  length.

The executable replay instantiates the primitive interface with the existing
Lean SHA-256, SHA-512, and Keccak models, the SHA-384 IV and truncation, and
HMAC composition. It runs the shared known-answer and rejection vectors in
Lean. [Primitive model](KeyDerivationReference.lean) · [Vector driver](KeyDerivationVectors.lean)

The proof scope is byte-level functional composition. Runtime source refinement
and compiled side-channel behavior are separate obligations.

From the repository root, run with Lean 4.31.0. On Windows, load the
[ABC environment](../../../../../tools/build/README.md#windows-local-storage)
first to use the configured temporary directory.

```sh
python -B src/internal/providers/key-derivation/spec/check.py
```

[NIST SP 800-108 Rev. 1 Update 1](https://doi.org/10.6028/NIST.SP.800-108r1-upd1) ·
[NIST SP 800-56C Rev. 2](https://doi.org/10.6028/NIST.SP.800-56Cr2) ·
[RFC 8418 §2.1](https://www.rfc-editor.org/rfc/rfc8418.html#section-2.1) ·
[RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)
