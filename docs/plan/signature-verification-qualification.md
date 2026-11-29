# Signature verification qualification

[Qualification index](README.md) · [Profiles and SDKs](../../src/internal/providers/signature-verification/README.md) · [Benchmarks](#benchmarks)

This portfolio provides 20 fixed signature verification profiles in C,
C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust, Swift and TypeScript.
Each profile takes a raw public key, message and fixed-width signature,
then returns a boolean. Applications own trust in the public key, protocol
algorithm selection and wire format conversion.

| Construction | Intended use and trade-offs | Primary references |
| --- | --- | --- |
| RSA PKCS #1 v1.5 | Verify signatures in protocols that specify PKCS #1 v1.5, including JOSE RS256/384/512. The encoded digest has a strict canonical format. A larger modulus increases key and signature size. | [RFC 8017 §§8.2, 9.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.2) · [RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3) |
| RSA-PSS | Verify PSS signatures where the digest, MGF1 digest and salt policy match. Here MGF1 uses the message digest and the salt is one digest long. This profile can verify JOSE PS256/384/512 at the corresponding modulus and digest. | [RFC 8017 §§8.1, 9.1 and Appendix B.2.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.1) · [RFC 7518 §3.5](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.5) · [Bellare and Rogaway on PSS](https://web.cs.ucdavis.edu/~rogaway/papers/exact.pdf) |
| ECDSA P-384, P-521 and P-256 | Verify signatures using a fixed curve and SHA-2 digest. P-384/SHA-384 and P-521/SHA-512 correspond to JOSE ES384 and ES512. Other pairings are for formats which name them explicitly. The SDK uses raw scalars and accepts both valid S values. | [FIPS 186-5 §6](https://csrc.nist.gov/pubs/fips/186-5/final) · [SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final) · [SEC 1 §§2.3, 4.1.4](https://www.secg.org/sec1-v2.pdf) · [RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) |
| ECDSA secp256k1/SHA-256 | Verify secp256k1 ECDSA signatures in protocols that hash with SHA-256, including JOSE ES256K. A protocol that requires low-S must enforce that rule at its own boundary. | [SEC 2 §2.4.1](https://www.secg.org/sec2-v2.pdf) · [RFC 8812 §3.2](https://www.rfc-editor.org/rfc/rfc8812.html#section-3.2) |
| SHA-2 | The provider hashes raw messages with SHA-256, SHA-384 or SHA-512 as fixed by the profile. ECDSA uses the standard truncation to the order bit length. | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [FIPS 186-5 §6.4](https://csrc.nist.gov/pubs/fips/186-5/final) |

Parse DER signatures, certificates, JWKs, COSE keys and protocol envelopes
before passing the raw inputs to the SDK. For an Orbbit SSO consumer, RSA rows cover public
signature verification for matching SAML and WebAuthn payloads after key
and message parsing. The ECDSA rows cover the stated curve/digest pairs.
The existing P-256/SHA-256 profile is the matching mathematical primitive
for WebAuthn ES256. Ethereum signatures require Keccak-based digest handling
and may require key recovery, which are separate operations.

## Verification

The corpus contains 306 public-only cases, with 92 expected accepts and
214 expected rejects. It includes empty and binary messages, exact-width
and truncated encodings, wrong messages, off-curve points, zero and
out-of-range scalars, both valid ECDSA S forms, wrong RSA padding, and
wrong PSS salt lengths or MGF1 digests. The 26 selected Wycheproof cases
cover RSA-2048 PKCS #1 v1.5/SHA-256, RSA-2048 PSS/SHA-256,
ECDSA P-384/SHA-384 and ECDSA secp256k1/SHA-256. ABC rejects the
Wycheproof case that omits the DER DigestInfo NULL parameters.
Synthetic cases use
ephemeral PyCA/OpenSSL keys and are checked before writing the corpus.
Regeneration produces fresh public keys and signatures. [Public cases](../../src/internal/providers/signature-verification/vectors.txt) · [Generator](../../tools/compatibility/portfolio/signature_verification_vectors.py) · [Pinned Wycheproof source](https://github.com/C2SP/wycheproof/tree/65ca494727a52944c204441c860b039e6786b99b/testvectors_v1)

Lean checks construction and input-contract theorems and replays the
same corpus using executable RSA and ECDSA references. External
cryptographic providers, executable refinement, complete elliptic
curve arithmetic proofs and application-level key authenticity have
separate assurance obligations. The provider version, operating system
and CPU remain part of the evidence for a specific deployment.
[Proof index](../../src/internal/providers/signature-verification/spec/README.md) · [Assurance policy](../security/trust-and-source-policy.md)

## Benchmarks

The driver times public verification with key import, message hashing
and signature verification included. It measures three valid message
sizes per profile, 16, 256 and 4,096 bytes, for 60 workload rows per
language. Each row records the profile, message length, repetition count
and total elapsed nanoseconds. Divide elapsed time by repetitions for a
mean operation duration. Keep the platform and provider metadata with
the results. Compare lanes only on equivalent hardware and workloads,
and use repeated runs for timing claims.

```sh
python -B -m tools.compatibility.portfolio.signature_verification --output .abc/artifacts/signature-verification --bench
```

The workflow publishes CSVs, tool versions and logs as CI artifacts.
Provider and hardware choices influence these results. Measure a
protocol consumer separately to capture certificate or envelope parsing,
application concurrency, and key reuse. [Compatibility driver](../../tools/compatibility/portfolio/signature_verification.py) · [CI workflow](../../.github/workflows/signature-verification.yml) · [Benchmark methodology](../../tools/benchmarks/README.md)

On the Windows x64 development host, the 4,096-byte message benchmark
for RSA-4096 PSS/SHA-512 took 86.1 ms in one Bouncy Castle measurement.
The .NET platform path averaged 85.8 μs over 467 calls on the same host
and passed the same rejection corpus. This pair of runs measures the
end-to-end SDK call, including public key import.

## Remaining assurance work

Extend provider source or machine-code refinement, benchmark competing
backends on the same host, and measure cross-platform timing variance.
Protocol consumers should also exercise their key and signature import
paths against the same policy before deployment. [Portfolio verification](portfolio-verification.md)
