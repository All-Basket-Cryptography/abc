# AES-192-GCM

[Authenticated encryption](../README.md) · [Language implementations](../../providers/aes-aead/README.md) · [繁體中文](#繁體中文)

AES-192-GCM encrypts payload bytes using AES in counter mode. GHASH binds associated data (AAD) and ciphertext before AES masks the authenticator. The ABC profile uses a 24-byte key, a 12-byte nonce and a 16-byte tag. Its packet layout is ciphertext followed by the tag. [NIST SP 800-38D §§5–8](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST FIPS 197 §5](https://csrc.nist.gov/pubs/fips/197/final)

## Integration and limits

Compare implementations or integrate the AEAD where the protocol explicitly selects a 192-bit AES key. JSON Web Encryption uses this combination for its `A192GCM` content-encryption option. In JWE the ciphertext and tag occupy separate fields, so map ABC’s combined output to those fields at the serialization boundary. [RFC 7518 §5.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-5.3)

ABC’s one-shot payload bound is 2,147,483,631 bytes (`2^31 - 1 - 16`) and its AAD bound is 2,147,483,647 bytes (`2^31 - 1`). GCM permits parallel processing and can benefit from carry-less multiplication instructions. Provider dispatch and message size affect the result. Each encryption under a given key requires a unique nonce. Open authenticates the exact AAD and packet before returning plaintext to the caller. Check provider resource limits when choosing the maximum accepted application message size.

## Evidence and implementation

Select `aes192-gcm` in the [language entry points](../../providers/aes-aead/README.md). The [shared vectors](../../providers/aes-aead/vectors.txt) cover valid and rejected packets. The qualification report records interoperation, benchmark targets and [the scope of the Lean checks](../../providers/aes-aead/rust/spec/README.md). [Qualification and benchmarks](../../../../docs/plan/aes-aead-qualification.md) · [Registry record](../../../../registry/records/construction/aes-192-gcm.json)

## 繁體中文

AES-192-GCM 採用 24 位元組金鑰、12 位元組 nonce、16 位元組標籤，封包為密文接標籤。GCM 以計數器模式加密，GHASH 將 AAD 與密文納入驗證。單次呼叫的明文或密文上限為 2,147,483,631 位元組，AAD 上限為 2,147,483,647 位元組；實際資源與 provider 限制仍適用。

本方案適用於協定指定 192 位元 AES 金鑰或 JWE 選用 `A192GCM` 的情境。JWE 分別編碼密文與標籤，整合時應按規格拆分 ABC 的合併輸出。 同一把金鑰下，每次加密都需要唯一的 nonce。解密驗證成功後才回傳明文。請以 `aes192-gcm` 選擇方案，並從[資格驗證紀錄](../../../../docs/plan/aes-aead-qualification.md)查閱各語言的驗證範圍、Lean 證明與量測條件。
