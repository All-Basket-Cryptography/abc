# Cryptographic interoperability qualification

[Qualification index](README.md) · [Profiles and SDKs](../../src/internal/providers/interop/README.md) · [Benchmarks](#benchmarks)

This portfolio adds 20 profiles with public entry points in C, C++, C#,
Go, Java, JavaScript, Kotlin, Python, Rust, Swift and TypeScript. The shared
corpus tests exact byte compatibility between published examples and the
runtime providers.

| Construction | Contract and intended use | Primary references |
| --- | --- | --- |
| SHA-1, SM3, RIPEMD-160 | Fixed digest for the format which names it. SHA-1 and RIPEMD-160 have legacy interoperability uses. | [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [SM3 in RFC 8998](https://www.rfc-editor.org/rfc/rfc8998.html) · [RIPEMD-160 design and vectors](https://homes.esat.kuleuven.be/~bosselae/ripemd160.html) |
| Keccak-256 | 1,088-bit rate, full 24-round Keccak-p[1600] permutation and domain byte `0x01`. Use for formats such as Ethereum which specify this legacy-tail encoding. | [Keccak specification](https://keccak.team/keccak_specs_summary.html) · [FIPS 202 domain for SHA-3](https://csrc.nist.gov/pubs/fips/202/final) |
| HMAC | Normalizes a byte key to the digest's block width and returns a full tag. SHA-512/224 and SHA-512/256 use dedicated IVs. SHA-3 HMAC uses the selected SHA-3 rate. | [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html) · [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) |
| HOTP and TOTP | Unsigned 64-bit counter encoded in big-endian form, HMAC dynamic truncation, and zero-padded ASCII. TOTP uses epoch zero and a 30-second step. The server owns enrollment, validation windows and replay state. | [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html) · [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) |
| PBKDF2-HMAC-SHA1 | Raw-byte passwords and salt, positive output length and iterations. Select work factors and resource limits in the caller. | [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) · [RFC 6070 test vectors](https://www.rfc-editor.org/rfc/rfc6070.html) |
| HKDF | RFC 5869 extract and expand parameterized by SHA3-256, SHA3-512 or SM3. Empty salt uses the RFC defaults. Output may be empty and is bounded to 255 digest blocks. These variants require peers to select the same hash and transcript. | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) |

Use the SHA-1 and RIPEMD-160 entries for compatibility with existing formats.
In new collision-sensitive protocols, select a current approved digest.
Use a current password-hashing construction and trusted work policy for new
password deployments. [NIST SHA-1 transition](https://www.nist.gov/news-events/news/2022/12/nist-transitioning-away-sha-1-all-applications)

## Verification

The 232 public cases include published OTP, HMAC, digest and PBKDF2 vectors
and supplemental provider comparisons. They cover leading-zero codes,
the largest unsigned 64-bit factor, long HMAC keys, zero and maximum HKDF
output, and binary passwords. Runtime rejection tests cover invalid OTP
parameters, zero PBKDF2 iterations and out-of-range HKDF output.
[Fixture and provenance](../../src/internal/providers/interop/vectors.txt) · [Generator](../../tools/compatibility/portfolio/interop_vectors.py)

The Lean replay checks the published framing, bounds and arithmetic
properties listed in the proof index. It uses explicit digest or PRF
assumptions for provider-backed constructions. Provider source refinement,
leakage evaluation and production qualification are tracked separately.
[Proof index](../../src/internal/providers/interop/spec/README.md) · [Assurance policy](../security/trust-and-source-policy.md)

## Benchmarks

The driver exercises each public SDK and records 60 measurements per
language. Hash and MAC workloads use 16, 256 and 4,096 input bytes. OTP uses
6, 7 and 8 digits. KDF workloads derive 16, 32 and 64 output bytes, with
1,000 rounds for the PBKDF2 measurement. The timing harnesses warm each case
before measuring. These measurements describe the recorded provider, host
and parameter choices.

```sh
python -B -m tools.compatibility.portfolio.interop --output .abc/interop-benchmarks --bench
```

[Replay and benchmark driver](../../tools/compatibility/portfolio/interop.py) · [Benchmark methodology](../../tools/benchmarks/README.md)
