# HKDF-SHA-256

[Key derivation](../README.md) · [Implementations by language](impl/README.md) · [Specification and verification](spec/README.md)

## Construction and application

HKDF uses HMAC-SHA-256 in two steps. Extract computes a 32-byte pseudorandom key (PRK) from the salt and input keying material. Absent salt is equivalent to a 32-byte zero HMAC key. Expand generates each 32-byte block as `HMAC(PRK, previous || info || counter)` with an empty previous block initially, a one-byte counter from 1 to 255, and truncation to the requested output length. The maximum is 8,160 bytes, and a zero-length output is allowed. [RFC 5869 §§ 2–3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) · [ABC HMAC-SHA-256](../../mac/hmac-sha256/README.md)

Use HKDF to generate subkeys from suitable secret keying material, including shared secrets from authenticated key-exchange protocols. Give each purpose an unambiguous protocol-defined `info` value and follow the protocol's exact salt, transcript and label encoding. TLS 1.3, for example, builds a key schedule with its own labeled HKDF expansion. HKDF lacks a mechanism to slow password guessing. Choose a [password KDF](../README.md) for human-chosen secrets. [RFC 5869 §§ 3–4](https://www.rfc-editor.org/rfc/rfc5869.html#section-3) · [TLS 1.3 key schedule](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1)

## Implementations and assurance

The Rust API offers `derive(salt, input, info, output)` and a split API with `extract(salt, input)`, `Prk::expand(info, output)` and `Prk::as_bytes()`. The free `expand` takes an already pseudorandom key of at least 32 bytes. The caller supplies output storage. Consult each language README for byte ownership, preflight rules, RFC vectors and the 255th counter case where covered. [Rust API and test command](impl/rust/README.md) · [All 11 languages](impl/README.md) · [RFC test vectors](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A)

Lean checks the extracted portable Rust `extract`, `expand`, `derive`, and the public PRK methods against the RFC byte recurrence and API length contract. It proves exact output preservation on error, the last permitted counter without wraparound, and truncation to the requested length. Security of derived keys depends on the input keying material and HMAC assumptions. Compiled timing, host key erasure and source correspondence for other languages remain research work. [Lean statements](spec/README.md#checked-refinement) · [Pinned replay](../../../../tools/verification/hmac-hkdf/README.md) · [Krawczyk's HKDF analysis](https://eprint.iacr.org/2010/264)

## Benchmark

A paired prepared-HMAC comparison on Windows x64, Intel Core i7-12700K and Node 24.12.0 used 128-byte HKDF outputs. The JavaScript median moved from 27.88 to 14.92 µs and the TypeScript median from 34.51 to 21.36 µs. The runner checks bytes against direct Node OpenSSL and records 11 alternating samples, source fingerprints and the fixture. Reproduce the same fixture to compare revisions. [Raw paired data](../../../../docs/status/hmac-prepared-ecmascript-benchmark.json) · [Reproduction](../../../../tools/benchmarks/README.md#paired-sha-256-and-hmac-key-state-measurements) · [Portfolio evidence](../../../../docs/plan/portfolio-verification.md)
