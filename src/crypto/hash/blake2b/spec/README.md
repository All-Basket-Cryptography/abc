# BLAKE2b buffer model

[Algorithm guide / 演算法指南](../README.md) · [Implementations](../impl/README.md)

[Blake2bBuffer.lean](Blake2bBuffer.lean) describes the pending-buffer length when a sequential BLAKE2b context reserves its final 128-byte block. At exact positive multiples of 128, the final full block stays pending so finalization can set the RFC final-block flag on the correct compression. The model checks arithmetic for both partial input and aligned cases. [RFC 7693 §3.3](https://www.rfc-editor.org/rfc/rfc7693.html#section-3.3)

Use the pinned Lean 4.31.0 from the repository root.

```sh
lean -DwarningAsError=true src/crypto/hash/blake2b/spec/Blake2bBuffer.lean
```

The BLAKE2b [differential checker](../verify.py) compares streaming and one-shot implementations with an independent oracle. Full source refinement of the parameter block, counter, compression and output remains open. [Portfolio verification](../../../../../docs/plan/portfolio-verification.md)

Lean 模型證明最後完整區塊保留的長度條件，確保最後區塊旗標有正確的作用位置。完整壓縮、參數區塊與串流來源精化仍在計畫中。
