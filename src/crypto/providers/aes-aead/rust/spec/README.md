# Fixed-profile AES AEAD model

[Rust provider](../README.md) · [Lean source](AesAeadProfiles.lean)

The independent CCM model uses a functional 16-byte block encryptor
parameter. It models the SP 800-38C `B0` block, the two supported
associated-data length encodings, CBC-MAC over the separate padded AAD
and payload sections, the counter blocks, CTR output, and masking the
full tag with counter zero. Lean checks the fixed header width, distinct
CBC-MAC and counter headers, injective in-domain counter encoding, no
extra block for aligned payload, and the use of a nonzero payload counter
inside the supported range. The open/seal round trip covers arbitrary
admitted byte lists. The rejection theorem checks that a full tag
mismatch returns no plaintext.

The GCM model checks the 96-bit-nonce initial counter width and shows
that the signed one-shot API bounds fit the standard counter and 64-bit
length fields. These results cover the explicit model. Correspondence to
extracted Rust and compiled providers, cryptographic security and
platform-level side-channel properties remain separate obligations.
[SP 800-38C §6 and Appendix A](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) ·
[SP 800-38D §7.1](https://csrc.nist.gov/pubs/sp/800/38/d/final)

Use Lean 4.31.0 with warnings treated as errors.

```powershell
lean -DwarningAsError=true src/crypto/providers/aes-aead/rust/spec/AesAeadProfiles.lean
python -B src/crypto/providers/aes-aead/rust/spec/check.py --negative-controls
```

The final declarations print the transitive axiom set for each public
theorem. The replay driver checks those sets and rejects changes to the
AAD length threshold, payload counter numbering, and plaintext release
condition.

## 繁體中文

Lean 模型涵蓋 CCM 的 CBC-MAC、區塊填補、關聯資料長度編碼、
CTR 計數器與認證標籤。證明可用輸入能正確往返，完整標籤不符時
沒有明文輸出。GCM 證明檢查固定 nonce 的初始區塊與計數器、長度
欄位的界限。這些定理以抽象的單區塊加密函式為前提，完整的 Rust
來源對應、側通道和部署仍需另外驗證。
