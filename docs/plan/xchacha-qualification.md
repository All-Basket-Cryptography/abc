# XChaCha qualification

[Qualification index](README.md) · [XChaCha20 SDKs](../../src/crypto/cipher/xchacha20/impl/README.md) · [XChaCha20-Poly1305 SDKs](../../src/crypto/aead/xchacha20-poly1305/impl/README.md)

| Profile | Key and nonce | Algorithm behavior |
| --- | --- | --- |
| [XChaCha20](../../src/crypto/cipher/xchacha20/README.md) | 32-byte key, 24-byte nonce | Raw stream XOR at an explicit uint32 counter. One call accepts at most 2³¹−1 bytes, and `ceil(length / 64)` cannot exceed `2³² − counter`. |
| [XChaCha20-Poly1305](../../src/crypto/aead/xchacha20-poly1305/README.md) | 32-byte key, 24-byte nonce | Outputs ciphertext with an appended 16-byte tag. Maximum plaintext is 2³¹−17 bytes and maximum associated data is 2³¹−1 bytes. An authenticated open returns plaintext only after tag verification. |

HChaCha20 initializes 16 little-endian words from four constants, eight key words, and four nonce-prefix words. It runs ten column-and-diagonal double rounds. It serializes words 0–3 and 12–15 into a 32-byte subkey, omitting ChaCha20's feed-forward addition. The derived nonce is four zero bytes followed by the last eight bytes of the outer nonce. The inner AEAD uses RFC 8439, with block zero deriving the Poly1305 key and the payload stream starting at block one. In OpenSSL raw paths, the high word of the provider's little-endian 64-bit counter is zero for every admitted block, so its input word layout agrees with the IETF layout. [XChaCha draft §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439 §2](https://www.rfc-editor.org/rfc/rfc8439.html#section-2) · [OpenSSL EVP ChaCha20](https://docs.openssl.org/3.5/man3/EVP_chacha20/)

The extended nonce makes random nonce generation practical when each key has many independent senders. Each encryption still needs a unique nonce under its key. Raw XChaCha20 only provides confidentiality and is suitable when a protocol defines its own authentication and counter handling. Use the exact algorithm, key separation, nonce, and serialized AAD specified by the enclosing protocol. The XChaCha construction is documented in an expired IRTF Internet-Draft. RFC 8439 specifies its inner constructions. [ChaCha design paper](https://cr.yp.to/chacha/chacha-20080128.pdf) · [XChaCha draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/) · [libsodium interoperability notes](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

## Runtime replay

The shared [fixture](../../src/internal/providers/xchacha/vectors.txt) has 30 XChaCha20 and 88 XChaCha20-Poly1305 cases. It uses the draft's published keystream and combined AEAD packet as known answers. Deterministic supplemental cases cover empty input, 16-byte and 64-byte boundaries, the last available counter blocks, truncated tags, and changes to AAD, ciphertext, tag, or either part of the nonce. The generator checks the separately published HChaCha20 subkey. [Draft §2.2.1 and Appendix A.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2.1)

Candidate `71a3af2` passed all 118 vectors in C, C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust, and TypeScript on Windows x64, and Swift on macOS arm64. The two replay environments used fixture SHA-256 `46576ab36d045b693cb8ae67fe3cd47499ec0b2ed6dd4321c1226332e08003be`. [Swift GitHub Actions job](https://github.com/All-Basket-Cryptography/abc/actions/runs/46248011374/job/141299487929)

On Windows, load the [ABC environment](../../tools/build/README.md#windows-local-storage) and install the toolchains and providers documented by each language entry. The default replay selects the ten Windows lanes. Use `--languages swift` with a separate output directory on macOS Apple Silicon.

```powershell
. ./tools/build/abc-env.ps1
python -B src/internal/providers/xchacha/make_vectors.py
python -B -m tools.compatibility.portfolio.xchacha --inventory
python -B -m tools.compatibility.portfolio.xchacha --output (Join-Path $env:ABC_ARTIFACT_DIR 'xchacha-replay')
```

Go, Rust and Swift compose the repository's portable inner algorithms. C and C++ share OpenSSL EVP. Python and the Node.js entry points also use OpenSSL, through their own runtime wrappers. Java, Kotlin and C# exercise pinned Bouncy Castle APIs for AEAD. This lineage matters when judging which results give independent corroboration. [Provider build guides](../../src/internal/providers/xchacha/README.md#providers-by-language)

## Formal verification

The Lean construction model reuses the RFC 8439 reference models and covers the HChaCha20 state and published subkey, derived nonce, counter admission, raw XOR round trip, combined-packet AEAD round trip, and authentication-gated open. Lean 4.31.0 checked 21 theorems and rejected three altered models. The axiom audit is runnable from the Rust leaf. Source-to-model refinement for the runtime implementations, provider and compiler leakage, and the computational security reduction remain separate obligations. [Lean model and scope](../../src/internal/providers/xchacha/rust/spec/README.md)

## Benchmarks

Run `node tools/benchmarks/xchacha.mjs` after provisioning Node.js 24.12.0. The benchmark checks both language wrappers before timing, warms each workload, alternates language order, and takes nine batch medians. Sizes are 64 bytes, 1 KiB, 64 KiB, and 1 MiB. The timed operation includes subkey derivation, provider initialization, and result allocation. These measurements use public synthetic inputs on an Intel Core i7-12700K, Windows x64, with Node 24.12.0 and OpenSSL 3.5.4. [Raw samples and source digests](../status/xchacha-benchmark-win-x64.json) · [Benchmark runner](../../tools/benchmarks/xchacha.mjs)

| 1 KiB operation | JavaScript median | TypeScript median |
| --- | ---: | ---: |
| XChaCha20 XOR | 4.184 µs | 4.075 µs |
| XChaCha20-Poly1305 seal | 5.178 µs | 5.227 µs |
| XChaCha20-Poly1305 open | 4.821 µs | 4.843 µs |

The measurements cover the two Node wrappers on one host. Comparing providers for deployment also requires the target CPU, representative message sizes and concurrency, and separate leakage evidence. [Performance and leakage methods](../../tools/benchmarks/README.md)
