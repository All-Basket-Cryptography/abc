# XChaCha20 and XChaCha20-Poly1305 in C

[Provider index](../README.md) · [Public C11 header](xchacha.h) · [Shared vectors](../vectors.txt) · [OpenSSL development setup](../../extended/c/README.md)

The C11 implementation derives a 32-byte subkey using HChaCha20 and the first
16 bytes of the 24-byte nonce. OpenSSL 3 EVP processes the raw ChaCha20 stream
or the RFC 8439 ChaCha20-Poly1305 construction. The raw EVP IV combines an
eight-byte little-endian counter with the nonce suffix. The input cap and
counter check keep every used counter in the 32-bit IETF interval, where the
upper four counter bytes are zero. AEAD uses the 12-byte IETF nonce formed
by four zero bytes and the same eight-byte suffix.

`abc_xchacha20_xor` takes an explicit initial block counter. The raw stream
provides confidentiality only. Use distinct nonces for each message under a
key, and separate keys for raw and AEAD use. `abc_xchacha20_poly1305_seal`
emits ciphertext followed by the full 16-byte tag. Its matching `open` operation
copies plaintext after authenticating the tag and AAD. Authentication failure
has its own status. All three operations preserve the destination on error and
accept overlap, including in-place processing, by using private storage that is
cleared before release. This costs an additional buffer and copy. The raw and
AAD limits are 2,147,483,647 bytes, and the AEAD plaintext limit is 2,147,483,631
bytes. Apply smaller application limits for untrusted data where appropriate.

```sh
python -B src/crypto/providers/xchacha/c/check.py --language c --ubsan
```

The checker builds C11 with Clang's undefined-behavior sanitizer and prints the
OpenSSL version found at runtime. It tests exact ciphertext and tags, the last
admitted raw counter block, failed-open output preservation, and overlapping
buffers. Provider binary timing and resource use depend on the deployment build.

[XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) · [OpenSSL EVP ChaCha20](https://docs.openssl.org/3.5/man3/EVP_chacha20/)

## 繁體中文

C11 先以 HChaCha20 和 nonce 前 16 位元組衍生子金鑰，再由 OpenSSL 3 EVP
處理 ChaCha20 或 ChaCha20-Poly1305。raw 的長度檢查限制計數器不得越過 32 位元
範圍。AEAD 使用 24 位元組 nonce 與完整 16 位元組標籤，驗證標籤及 AAD 成功後
才寫入明文。函式用獨立暫存處理重疊緩衝區，失敗會保留呼叫端原有輸出。
請為同一金鑰下的每則訊息使用不同 nonce，並分開管理 raw 和 AEAD 金鑰。

上方指令以 Clang UBSan 驗證共用向量與重疊緩衝區，並輸出實際載入的 OpenSSL
版本。實際效能及側通道特性仍須依部署環境評估。
