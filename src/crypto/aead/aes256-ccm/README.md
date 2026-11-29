# AES-256-CCM

[Authenticated encryption](../README.md) · [Language implementations](../../providers/aes-aead/README.md)

AES-256-CCM uses AES in counter mode and a CBC-MAC over a formatted message that binds AAD and plaintext. AES also masks the authentication tag. The ABC profile uses a 32-byte key, a 12-byte nonce and a 16-byte tag. Its packet layout is ciphertext followed by the tag. [NIST SP 800-38C §§5–6 and Appendix A](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) · [NIST FIPS 197 §5](https://csrc.nist.gov/pubs/fips/197/final)

## Integration and limits

Use this parameter selection for protocols requiring a 256-bit AES key and full-tag CCM. RFC 5116 specifies those parameters for `AEAD_AES_256_CCM`. Protocol code manages the nonce sequence, record framing and key lifecycle. [RFC 5116 §5.4](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.4)

The 12-byte nonce leaves three bytes for the plaintext length in CCM formatting, so the payload bound is 16,777,215 bytes (`2^24 - 1`). ABC caps AAD at 2,147,483,647 bytes (`2^31 - 1`). CCM formats the length before processing the payload and performs sequential CBC-MAC work as well as CTR encryption. Each encryption under a given key requires a unique nonce. Open authenticates the exact AAD and packet before returning plaintext to the caller. Check provider resource limits when choosing the maximum accepted application message size.

## Evidence and implementation

Select `aes256-ccm` in the [language entry points](../../providers/aes-aead/README.md). The [shared vectors](../../providers/aes-aead/vectors.txt) cover valid and rejected packets. The qualification report records interoperation, benchmark targets and [the scope of the Lean checks](../../providers/aes-aead/rust/spec/README.md). [Qualification and benchmarks](../../../../docs/plan/aes-aead-qualification.md) · [Registry record](../../../../registry/records/construction/aes-256-ccm.json)
