# AES-256-CCM

[Authenticated encryption](../README.md) · [Language implementations](../../providers/aes-aead/README.md) · [繁體中文](#繁體中文)

AES-256-CCM uses AES in counter mode and a CBC-MAC over a formatted message that binds AAD and plaintext. AES also masks the authentication tag. The ABC profile uses a 32-byte key, a 12-byte nonce and a 16-byte tag. Its packet layout is ciphertext followed by the tag. [NIST SP 800-38C §§5–6 and Appendix A](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) · [NIST FIPS 197 §5](https://csrc.nist.gov/pubs/fips/197/final)

## Integration and limits

Use this parameter selection for protocols requiring a 256-bit AES key and full-tag CCM. RFC 5116 specifies those parameters for `AEAD_AES_256_CCM`. Protocol code manages the nonce sequence, record framing and key lifecycle. [RFC 5116 §5.4](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.4)

The 12-byte nonce leaves three bytes for the plaintext length in CCM formatting, so the payload bound is 16,777,215 bytes (`2^24 - 1`). ABC caps AAD at 2,147,483,647 bytes (`2^31 - 1`). CCM formats the length before processing the payload and performs sequential CBC-MAC work as well as CTR encryption. Each encryption under a given key requires a unique nonce. Open authenticates the exact AAD and packet before returning plaintext to the caller. Check provider resource limits when choosing the maximum accepted application message size.

## Evidence and implementation

Select `aes256-ccm` in the [language entry points](../../providers/aes-aead/README.md). The [shared vectors](../../providers/aes-aead/vectors.txt) cover valid and rejected packets. The qualification report records interoperation, benchmark targets and [the scope of the Lean checks](../../providers/aes-aead/rust/spec/README.md). [Qualification and benchmarks](../../../../docs/plan/aes-aead-qualification.md) · [Registry record](../../../../registry/records/construction/aes-256-ccm.json)

## 繁體中文

AES-256-CCM 採用 32 位元組金鑰、12 位元組 nonce、16 位元組標籤，封包為密文接標籤。CCM 將 AAD 與明文編碼後交給 CBC-MAC，並以計數器模式加密。此 nonce 長度留下三個位元組的訊息長度欄，單次明文或密文上限為 16,777,215 位元組。ABC 將 AAD 上限設為 2,147,483,647 位元組。

此方案適用於指定 256 位元 AES 金鑰及完整 CCM 標籤的協定。RFC 5116 的 `AEAD_AES_256_CCM` 使用相同參數。nonce 順序、紀錄格式及金鑰生命週期仍由協定層處理。 同一把金鑰下，每次加密都需要唯一的 nonce。解密驗證成功後才回傳明文。請以 `aes256-ccm` 選擇方案，並從[資格驗證紀錄](../../../../docs/plan/aes-aead-qualification.md)查閱各語言的驗證範圍、Lean 證明與量測條件。
