# AES authenticated encryption in C

[Provider index](../README.md) · [Public header](aes_aead.h) · [Vectors](../vectors.txt)

The C11 entry point selects AES-192-GCM or AES-CCM with 128-, 192-, or 256-bit
keys. OpenSSL EVP provides AES and the corresponding authenticated mode. Each
call uses a 12-byte nonce and a full 16-byte tag. The packet format is
ciphertext followed by the tag. For each encryption key, the caller assigns
a distinct nonce and chooses an application message and key-usage limit.

`abc_aes_aead_seal` and `abc_aes_aead_open` accept caller-owned spans with
exact output lengths. For CCM, the maximum plaintext is 16,777,215 bytes.
For GCM, the one-shot API limits plaintext to `INT_MAX - 16` bytes.
AAD is limited to `INT_MAX` bytes. Apply practical resource bounds where
the inputs come from another party.

OpenSSL requires the CCM payload length before absorbing AAD. CCM verifies
the tag in the payload update. GCM verifies it at finalization. The ABI copies
the result to the caller only on success and clears the private output buffer
before freeing it. Authentication failure is a distinct status. The fixture
replay checks that a failed open preserves the caller's destination bytes.
[OpenSSL AEAD interface](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/) · [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) · [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

From the repository root, use the pinned Windows x64 OpenSSL header/DLL
setup in the [native C guide](../../extended/c/README.md). On Unix the checker
obtains compiler flags and linker inputs from `pkg-config libcrypto`.
The output identifies the provider used at runtime.

```sh
python -B src/crypto/providers/aes-aead/c/check.py --language c --ubsan
```

The C source checks input dimensions and OpenSSL's return values. Compiled
provider side-channel evidence and platform-specific assurance must be
evaluated separately.

## 繁體中文

C11 ABI 透過 OpenSSL EVP 提供 AES-192-GCM 和三種 AES-CCM 金鑰長度。
封包由密文接上 16 位元組標籤，nonce 固定為 12 位元組，並由呼叫端
保證同一把金鑰下每次加密使用不同 nonce。CCM 明文上限是 16,777,215
位元組，GCM 與 AAD 還受單次呼叫的整數長度限制。

解密先在暫存緩衝區處理，認證通過後才複製到呼叫端。失敗回傳獨立的
認證錯誤，測試也會核對失敗時輸出緩衝區未被改寫。Windows 可沿用
既有的固定版本 OpenSSL 設定，並使用上方的 Clang UBSan 重跑。
