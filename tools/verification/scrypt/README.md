# scrypt source verification

[Verification tools](../README.md) · [scrypt specification](../../../src/crypto/kdf/scrypt/spec/README.md)

The [Salsa20/8 checker](check.py) extracts the Rust body, lowers the supported LLBC operations and checks the result against the quarter-round and block-mixing model. With the pinned Rust, Charon and Lean toolchain available, run from the repository root.

```sh
python -B -m tools.verification.scrypt.check --negative-controls
```

The full scrypt proof also checks the bounds and buffer layout, BlockMix and ROMix, then composes two actual PBKDF2 calls with ROMix under the documented admissibility assumptions. Use the [scrypt specification replay commands](../../../src/crypto/kdf/scrypt/spec/README.md) for these checked layers and their provider scopes. [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914.html)

這個工具重跑 Salsa20/8 來源擷取和變異對照。完整 ROMix、參數檢查及 derive 證明請循 scrypt 規格頁的組合步驟。
