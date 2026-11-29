# XChaCha20-Poly1305

[Authenticated encryption](../README.md) · [Language SDKs](../../providers/xchacha/README.md) · [繁體中文](#繁體中文)

XChaCha20-Poly1305 derives a subkey with HChaCha20 using a 32-byte key and the first 16 bytes of a 24-byte nonce. It uses the subkey and `00000000 || nonce[16:24]` with the ChaCha20-Poly1305 construction in RFC 8439. ChaCha20 block 0 supplies the Poly1305 one-time key and payload encryption starts at block 1. The authenticator binds the exact associated data (AAD) and ciphertext. AAD remains visible. [XChaCha Internet-Draft §2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439 §§2.6 and 2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.6)

## Integration and limits

Use this profile when both ends of an application record format select its 24-byte nonce and full authentication tag. The long nonce reduces random collisions for systems that generate nonces independently. Use a cryptographically secure random generator when the protocol chooses random nonces, keep nonces unique per key, and enforce the protocol’s key lifetime. A repeated nonce under the same key repeats the derived stream and Poly1305 one-time key. Use separate keys when a system also implements the raw XChaCha20 stream. [XChaCha Internet-Draft §§2.1 and 3](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2.1) · [libsodium combined-mode API](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

| Parameter | ABC contract |
| --- | --- |
| Key and nonce | 32 and 24 bytes respectively |
| Plaintext and AAD | At most `2^31-1-16` bytes of plaintext and `2^31-1` bytes of AAD per call |
| Packet | Ciphertext followed by the 16-byte tag, up to `2^31-1` bytes in total |
| Open | Returns plaintext only after successful authentication. Use the same nonce and exact AAD bytes as seal. |

Nonce storage, protocol identification, framing, replay protection, and key rotation are supplied by the containing protocol. For interoperation, confirm the peer’s algorithm identifier, AAD serialization, and tag placement. The longer transmitted nonce and the fixed subkey derivation add per-record costs, which are most visible with small payloads. Compare the report’s measured platform and provider with the target application. [Qualification and benchmarks](../../../../docs/plan/xchacha-qualification.md)

## Evidence and literature

Scott Arciszewski’s archived and expired IRTF Internet-Draft defines the extended-nonce construction and publishes a known answer in Appendix A.3.1. ABC replays 88 AEAD cases, including that known answer, empty plaintext, truncated packets, and changes to the tag, AAD, nonce and ciphertext. The qualification report records implementation lineage in 11 languages and the scope of the Lean construction model. [XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [Shared fixture](../../providers/xchacha/vectors.txt) · [Qualification report](../../../../docs/plan/xchacha-qualification.md) · [Registry record](../../../../registry/records/construction/xchacha20-poly1305.json)

## 繁體中文

XChaCha20-Poly1305 用 32 位元組金鑰與 24 位元組 nonce 的前 16 位元組執行 HChaCha20。取得子金鑰後，將 4 個零位元組接上 nonce 最後 8 位元組，交給 RFC 8439 的 ChaCha20-Poly1305。第 0 個區塊產生 Poly1305 一次性金鑰，明文從第 1 個區塊開始加密。AAD 會參與驗證，仍保留原始可見內容。 [擴充 nonce 草案](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03#section-2) · [RFC 8439 §2.8](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8)

本方案適合收發兩端都指定 24 位元組 nonce 的紀錄格式。採用安全亂數可降低多個產生端獨立配置 nonce 時的碰撞機率，同一金鑰下仍須維持 nonce 唯一，並遵循換鑰與訊息量限制。明文上限為 `2^31-1-16` 位元組，AAD 上限為 `2^31-1` 位元組。封包為密文接完整 16 位元組標籤，驗證成功後才回傳明文。上層協定須定義 nonce 傳遞、AAD 編碼與重放防護。 [libsodium 合併模式](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)

共用向量含 88 筆 AEAD 案例，包含過期草案的公開已知答案、空輸入、截短封包，以及 nonce、AAD、密文或標籤遭修改時的拒絕行為。額外的 nonce 位元組和一次子金鑰衍生會影響小封包成本。各語言 SDK、Lean 證明邊界和實測條件見下列連結。 [語言 SDK](../../providers/xchacha/README.md) · [互通驗證和效能](../../../../docs/plan/xchacha-qualification.md)
