# Authenticated encryption with associated data

[Cryptography catalog](../README.md) · [繁體中文](#繁體中文)

An AEAD profile encrypts a payload and authenticates both the resulting
ciphertext and associated data (AAD), such as a protocol record header. AAD
remains visible. The protocol selects the algorithm, nonce encoding, tag
placement and key lifetime. ABC's maintained profiles use a full 16-byte tag.
XChaCha20-Poly1305 uses a 24-byte nonce. The other profiles below use 12 bytes.
Their key widths and packet APIs are listed per profile.

| Profile | Selection considerations |
| --- | --- |
| [AES-256-GCM](aes256-gcm/README.md) | AES counter mode with GHASH. Choose this wire profile for peers that require GCM. Compare the documented hardware and portable routes on the deployment target. |
| [AES-128-GCM](aes128-gcm/README.md) · [AES-192-GCM](aes192-gcm/README.md) | GCM with the specified 128- or 192-bit AES key. Select the exact wire profile of the peer protocol. |
| [AES-128-CCM](aes128-ccm/README.md) · [AES-192-CCM](aes192-ccm/README.md) · [AES-256-CCM](aes256-ccm/README.md) | Counter mode with CBC-MAC. The one-shot profile formats the payload length before processing AAD. |
| [ChaCha20-Poly1305](chacha20-poly1305/README.md) | IETF AEAD with a software-friendly stream cipher and one-time authenticator. Evaluate this route when peers support it and efficient AES/GHASH instructions are unavailable. |
| [XChaCha20-Poly1305](xchacha20-poly1305/README.md) | HChaCha20 subkey derivation and a 24-byte nonce. Use the exact extended-nonce packet format selected by the application peers. |

Allocate nonces uniquely per key and enforce the protocol's message and
lifetime limits across processes, restarts and key rotation. Pass each open
operation the same AAD bytes as seal. Process the decrypted payload only on
success. Use the language guide to check provider dependencies, buffer
ownership, failure semantics and conformance on your target. Run
[compatibility tests](../../../tools/compatibility/portfolio/README.md)
and compare workloads using the
[benchmark guide](../../../tools/benchmarks/README.md). For research, each
profile links its scoped verification evidence and outstanding obligations.

## 繁體中文

AEAD 同時保護訊息的機密性與完整性，也驗證標頭等不加密的附加資料
（AAD）。各方案使用完整 16 位元組標籤。XChaCha20-Poly1305 的 nonce
為 24 位元組，其餘方案為 12 位元組。金鑰長度與標籤封包方式依各方案而定。
協定仍須規範演算法識別和換鑰週期。

- [AES-256-GCM](aes256-gcm/README.md) 適合要求 GCM 互通的場景。採用前可比較目標平台的硬體加速與可攜路徑。
- [AES-128-GCM](aes128-gcm/README.md)、[AES-192-GCM](aes192-gcm/README.md) 與 [AES-CCM](../providers/aes-aead/README.md) 提供協定指定的金鑰長度與封包格式。
- [ChaCha20-Poly1305](chacha20-poly1305/README.md) 適合支援 IETF AEAD 的通訊協定，尤其值得在缺乏高效 AES 指令的平台量測。
- [XChaCha20-Poly1305](xchacha20-poly1305/README.md) 適合收發兩端都採用 24 位元組 nonce 的應用紀錄格式。

同一金鑰下的加密 nonce 必須唯一。設計時一併處理並行、重啟與換鑰。收發兩端須使用相同的 AAD 位元組，解密成功後才處理明文。各方案列出語言 SDK、互通測試、原始碼證明、效能資料與待驗證的部署條件。
