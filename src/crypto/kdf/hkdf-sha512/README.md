# HKDF-SHA-512

[Key derivation](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

HKDF-Extract uses HMAC-SHA-512 and the salt to extract a pseudorandom key from input keying material. HKDF-Expand binds the result to info and emits up to 16,320 bytes, or 255 times the 64-byte digest size. [RFC 5869 Sections 2.2, 2.3 and 3](https://www.rfc-editor.org/rfc/rfc5869.html) · [NIST FIPS 180-4 Section 6.4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it for a protocol-defined SHA-512 key schedule that binds derived keys to distinct context labels.

Use byte data and encode context unambiguously. For low-entropy passwords, use a dedicated password KDF and its resource policy. This profile accepts a zero-length output.

## Implementation and evidence

Use the ABC profile ID `hkdf-sha512` with the derivation operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/hkdf-sha-512.json)

## 繁體中文

HKDF-SHA-512 先以 HMAC 從輸入金鑰材料與 salt 擷取金鑰，再用 info 綁定情境並展開。輸出上限為 16,320 位元組，可要求零長度輸出。請事先約定情境與輸入的位元組編碼，低熵密碼應使用專用的密碼 KDF。

以 `hkdf-sha512` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
