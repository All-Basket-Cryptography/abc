# Signature verification proofs

[Provider and encodings](../README.md) · [Qualification and benchmarks](../../../../../docs/plan/signature-verification-qualification.md)

| Lean model | Claims |
| --- | --- |
| [RSA model](RsaEncoding.lean) | Fixed-width OS2IP/I2OSP are inverse on their admitted domains. An admitted modulus is odd and has the profile's exact bit width. RSAVP1 rejects representatives at or above the modulus. The repeated-squaring implementation computes exponent 65,537 modulo the public modulus. PKCS #1 v1.5 acceptance requires the complete DER DigestInfo and the exact FF padding. PSS requires the trailer, cleared top bit, correct mask length, delimiter and digest-width salt. |
| [RSA corpus replay](RsaReferenceVectors.lean) | Executable verification composes RSAVP1, classical SHA-2 and the two encoded-message checks for the RSA rows of the shared corpus. |
| [ECDSA wire model](EcdsaWire.lean) | The three widths have fixed big-endian round trips. The SEC 1 point form, coordinate range, curve equation, raw signature width, and scalar range are checked for the four curves. Both `s` and `n − s` have valid wire encodings when one is in range. P-521 encodings enforce the 521-bit field and scalar bounds. |
| [ECDSA equation and corpus replay](EcdsaReferenceVectors.lean) | The executable reference computes SHA-2, digest truncation and affine group operations for the ECDSA rows. Checked properties include generator membership, modular inverse soundness, addition of an opposite point, and canonical input requirements for acceptance. |

```sh
python -B src/internal/providers/signature-verification/spec/check.py
```

The runner uses the repository's pinned Lean toolchain and rejects
`sorry` and unexpected transitive axioms for the printed theorems. The
corpus supplies concrete SHA-2, RSA and elliptic curve arithmetic
observations. Open proof obligations include general correctness of
ECDSA group arithmetic, equivalence with external provider source and
compiled executables, unforgeability, and side-channel resistance.
[RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) · [SEC 1](https://www.secg.org/sec1-v2.pdf) · [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)
