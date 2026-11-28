# SHA3-256 specification and encoding

[Algorithm guide / 演算法指南](../README.md) · [Implementations](../impl/README.md)

[Sha3Encoding.lean](Sha3Encoding.lean) fixes the byte-aligned SHA3-256 domain encoding and output size. The related [Keccak-p[1600,24] specification](../../keccak-p1600/spec/README.md) covers the permutation, 1088-bit rate, and padding, including a final partial block. SHA3-256 uses a 256-bit digest and the SHA-3 domain suffix. SHAKE256 shares the permutation but uses its own domain encoding and variable output. [NIST FIPS 202 §§4–6](https://csrc.nist.gov/pubs/fips/202/final)

```sh
python src/lean/check.py sha3
```

That command checks the independent encoding model. For the exact Rust one-shot digest and the shared sponge proof, follow the [Keccak source replay](../../../../../tools/verification/keccak/README.md). Emitted-code behavior and other provider implementations have separate scopes.

此處檢查位元組模式的 SHA3-256 網域編碼及輸出長度。共用 Keccak 規格另外驗證置換和 sponge。可攜式 Rust digest 的來源重跑在 Keccak 驗證工具中。
