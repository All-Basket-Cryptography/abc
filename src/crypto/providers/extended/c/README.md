# Extended C profiles

[Extended profiles](../README.md) · [C API](extended.h) · [OpenSSL provider](extended.c)

The C11 API uses explicit profile IDs, byte views, and caller-owned output with
exact capacity. SHA-224, SHA-384, SHA-512/224, SHA-512/256, the three new fixed
SHA-3 widths, SHAKE128, and unkeyed BLAKE2s-256 use OpenSSL EVP digests. OpenSSL
also supplies HMAC, PBKDF2, and AES. The HKDF adapter implements RFC 5869
extract-and-expand with the provider HMAC, so `info` can exceed OpenSSL's
separate built-in HKDF limit of 1024 bytes. The prepared HMAC state is reused
across expansion blocks. [OpenSSL EVP digest API](https://docs.openssl.org/3.5/man3/EVP_DigestInit/) ·
[OpenSSL HMAC](https://docs.openssl.org/3.5/man7/EVP_MAC-HMAC/) · [RFC 5869 §§2.2–2.3](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.2)

`abc_ext_block` operates on a single 16-byte AES-128 or AES-192 block without
padding. Use `abc_ext_seal` and `abc_ext_open` for the AES-128-GCM profile with a
12-byte unique nonce and 16-byte appended tag. Open verifies the entire tag
before copying plaintext to caller memory. A rejected tag leaves the output
untouched, and temporary plaintext is cleared before release. The provider
boundary caps payload and AAD to the signed sizes of the OpenSSL update API.
Pointer storage must remain valid for the entire declared range. In particular,
pass disjoint input and output storage to the hash, MAC and derivation APIs.

From the repository root, use Clang and Python for the known-answer replay.
On Windows x64, set `ABC_OPENSSL_INCLUDE` to the OpenSSL development headers.
The build verifies the `libcrypto-3-x64.dll` binary fingerprint and uses
`llvm-dlltool` to build a matching import library. See `--help` for the
alternate pinned DLL and hash arguments. On Unix, install OpenSSL 3.x headers
and libraries discoverable as `libcrypto` through pkg-config.

```sh
python -B src/crypto/providers/extended/c/check.py --language c --ubsan
```

The Windows x64 run used Clang 21.1.8 and OpenSSL 3.5.4, DLL SHA-256
`9325e8486c61b3227abeacf635279a10b828a3b39bc1124a6b5159ae00174181`.
The C executable passed all 112 shared vectors for 20 profiles and checked
invalid output length, iteration count, nonce and tag lengths. The fixtures
also check tag rejection without output writes. Provider source refinement,
machine-code leakage and application-level key lifetime remain separate
verification work.

C11 介面提供確定的方案識別碼、輸入讀取範圍與輸出容量。底層使用
OpenSSL EVP，HKDF 將 HMAC 組合成 RFC 5869 的抽取及展開。AES-GCM
在驗證完整標籤後才交付明文。測試可選單一方案，也可驗證整組向量
及輸入邊界。
