# XChaCha qualification

[Roadmap](README.md) · [Language APIs](../../src/crypto/providers/xchacha/README.md) · [繁體中文](#繁體中文)

| Profile | Key and nonce | Algorithm behavior |
| --- | --- | --- |
| [XChaCha20](../../src/crypto/cipher/xchacha20/README.md) | 32-byte key, 24-byte nonce | Raw stream XOR at an explicit uint32 counter. One call accepts at most 2³¹−1 bytes, and `ceil(length / 64)` cannot exceed `2³² − counter`. |
| [XChaCha20-Poly1305](../../src/crypto/aead/xchacha20-poly1305/README.md) | 32-byte key, 24-byte nonce | Outputs ciphertext with an appended 16-byte tag. Maximum plaintext is 2³¹−17 bytes and maximum associated data is 2³¹−1 bytes. An authenticated open returns plaintext only after tag verification. |

HChaCha20 initializes 16 little-endian words from four constants, eight key words, and four nonce-prefix words. It runs ten column-and-diagonal double rounds. It serializes words 0–3 and 12–15 into a 32-byte subkey, omitting ChaCha20's feed-forward addition. The derived nonce is four zero bytes followed by the last eight bytes of the outer nonce. The inner AEAD uses RFC 8439, with block zero deriving the Poly1305 key and the payload stream starting at block one. In OpenSSL raw paths, the high word of the provider's little-endian 64-bit counter is zero for every admitted block, so its input word layout agrees with the IETF layout. [XChaCha draft §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439 §2](https://www.rfc-editor.org/rfc/rfc8439.html#section-2) · [OpenSSL EVP ChaCha20](https://docs.openssl.org/3.5/man3/EVP_chacha20/)

The extended nonce makes random nonce generation practical when each key has many independent senders. Each encryption still needs a unique nonce under its key. Raw XChaCha20 only provides confidentiality and is suitable when a protocol defines its own authentication and counter handling. Use the exact algorithm, key separation, nonce, and serialized AAD specified by the enclosing protocol. The XChaCha construction is documented in an expired IRTF Internet-Draft. RFC 8439 specifies its inner constructions. [ChaCha design paper](https://cr.yp.to/chacha/chacha-20080128.pdf) · [XChaCha draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/) · [libsodium interoperability notes](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

## Runtime replay

The shared [fixture](../../src/crypto/providers/xchacha/vectors.txt) has 30 XChaCha20 and 88 XChaCha20-Poly1305 cases. It uses the draft's published keystream and combined AEAD packet as known answers. Deterministic supplemental cases cover empty input, 16-byte and 64-byte boundaries, the last available counter blocks, truncated tags, and changes to AAD, ciphertext, tag, or either part of the nonce. The generator checks the separately published HChaCha20 subkey. [Draft §2.2.1 and Appendix A.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.2.1)

On Windows load the project's [F-drive environment](../../tools/build/README.md#windows-local-storage) and install the language providers documented by each leaf. A default replay on Windows exercises C, C++, C#, Go, Java, JavaScript, Kotlin, Python, Rust and TypeScript. The Swift package has a separate macOS Apple Silicon runner. Matching the fixture and source hashes ties the two sets of results together. [Swift GitHub Actions job](https://github.com/All-Basket-Cryptography/abc/actions/runs/46247194480/job/141296891639)

```powershell
. ./tools/build/abc-env.ps1
python -B src/crypto/providers/xchacha/make_vectors.py
python -B -m tools.compatibility.portfolio.xchacha --inventory
python -B -m tools.compatibility.portfolio.xchacha --output (Join-Path $env:ABC_ARTIFACT_DIR 'xchacha-replay')
```

Go, Rust and Swift compose the repository's portable inner algorithms. C and C++ share OpenSSL EVP. Python and the Node.js entry points also use OpenSSL, through their own runtime wrappers. Java, Kotlin and C# exercise pinned Bouncy Castle APIs for AEAD. This lineage matters when judging which results give independent corroboration. [Per-language source and API details](../../src/crypto/providers/xchacha/README.md)

## Formal verification

The Lean construction model reuses the RFC 8439 reference models and covers the HChaCha20 state and published subkey, derived nonce, counter admission, raw XOR round trip, and authentication-gated open. The axiom audit and mutation controls are runnable from the Rust leaf. Source-to-model refinement for the runtime wrappers, provider and compiler leakage, and the computational security reduction remain separate obligations. [Lean model and scope](../../src/crypto/providers/xchacha/rust/spec/README.md)

## Benchmarks

Run `node tools/benchmarks/xchacha.mjs` after provisioning Node.js 24.12.0. The benchmark checks both language wrappers before timing, warms each workload, alternates language order, and takes nine batch medians. Sizes are 64 bytes, 1 KiB, 64 KiB, and 1 MiB. The timed operation includes subkey derivation, provider initialization, and result allocation. These measurements use public synthetic inputs on an Intel Core i7-12700K, Windows x64, with Node 24.12.0 and OpenSSL 3.5.4. [Raw samples and source digests](../status/xchacha-benchmark-win-x64.json) · [Benchmark runner](../../tools/benchmarks/xchacha.mjs)

| 1 KiB operation | JavaScript median | TypeScript median |
| --- | ---: | ---: |
| XChaCha20 XOR | 4.184 µs | 4.075 µs |
| XChaCha20-Poly1305 seal | 5.178 µs | 5.227 µs |
| XChaCha20-Poly1305 open | 4.821 µs | 4.843 µs |

The measurements cover the two Node wrappers on one host. Comparing providers for deployment also requires the target CPU, representative message sizes and concurrency, and separate leakage evidence. [Performance and leakage methods](../../tools/benchmarks/README.md)

## 繁體中文

本輪新增 XChaCha20 串流加密與 XChaCha20-Poly1305 認證加密。兩者使用 32 位元組金鑰與 24 位元組 nonce。串流需要明確的 32 位元區塊計數器且只提供機密性。AEAD 將 16 位元組標籤附在密文後面，認證通過才能交付明文。使用長 nonce 可降低隨機生成的碰撞機率，同一金鑰下仍需避免重複。方案定義採用已到期的 IRTF 草案，內層 ChaCha20 與 Poly1305 的定義來自 RFC 8439。 [串流指南](../../src/crypto/cipher/xchacha20/README.md) · [AEAD 指南](../../src/crypto/aead/xchacha20-poly1305/README.md)

共用 118 筆向量可重跑 11 種語言。Lean 模型覆蓋子金鑰和 nonce 衍生、計數器限制、串流往返與認證後才輸出的性質。剩餘工作含各執行來源與模型的對應證明，以及目標平台的旁通道驗證。效能記錄為單一 Windows 主機上的 Node.js JavaScript 和 TypeScript 測量，保留完整樣本與原始碼雜湊供比較。 [語言入口](../../src/crypto/providers/xchacha/README.md) · [Lean 範圍](../../src/crypto/providers/xchacha/rust/spec/README.md) · [基準樣本](../status/xchacha-benchmark-win-x64.json)
