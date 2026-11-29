# XChaCha construction in Lean

[Rust provider](../README.md) · [Lean source](XChaChaProfiles.lean)

The model derives HChaCha20 from the existing RFC 8439 ChaCha double rounds. It proves that a vector-based round schedule agrees with the functional specification for arbitrary input state and round count. The subkey uses the eight outer words after 20 rounds and little-endian serialization. The Lean kernel checks the published draft subkey. The nonce proof fixes the first four bytes of the IETF nonce to zero, preserves the final eight bytes and shows that only the first sixteen input bytes affect the key derivation.

For XChaCha20, Lean checks counter non-wrap at each admitted byte, one-block capacity at `0xffffffff`, rejection of exhausted counters and arbitrary-length XOR inversion within the API bounds. XChaCha20-Poly1305 uses the repository's full IETF ChaCha20-Poly1305 reference model with the concrete ChaCha20 block and the derived inputs. Lean proves the combined packet format, arbitrary admitted `open(seal(...))`, short-packet rejection and no plaintext release when the full tag mismatches.

The checker audits each theorem's transitive axioms and verifies that changing the round count, the zero nonce prefix or the rejection branch fails the corresponding theorem. The model is independent of the Rust source and compiled providers. The audited theorems establish model correctness and leave source extraction and equivalence, cryptographic security and deployed side channels as separate verification obligations. [IRTF XChaCha Internet-Draft, §§2.1–2.3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)

```powershell
. ./tools/build/abc-env.ps1
python -B src/crypto/providers/xchacha/rust/spec/check.py --negative-controls
```

The checker uses Lean 4.31.0 and imports the local ChaCha20 and ChaCha20-Poly1305 proof sources. It builds those imports in process-local scratch storage.

## 繁體中文

Lean 檢查任意 HChaCha20 狀態的輪函式等價性、公開子金鑰向量、輸出字的位置、nonce 派生和計數器邊界。位元流定理涵蓋同一組參數下連續運算兩次可復原資料。認證加密定理使用完整的 ChaCha20-Poly1305 參考模型，涵蓋能通過長度檢查的任意資料、合併封包的 16 位元組標籤及其剖析、過短封包，以及標籤錯誤時沒有明文輸出。這些定理驗證 Lean 模型。Rust 與其他語言實作透過共同向量核對各自的輸出。
