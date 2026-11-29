# Extended Python profiles

[Extended portfolio](../README.md) · [Public entry point](core.py) · [Pinned Python provider](../../python/README.md)

The module accepts immutable `bytes`. Choose the exact profile ID in `digest`, `authenticate`, `hkdf`, `pbkdf2` or `aes_block`. `seal` and `open_authenticated` accept a 16-byte AES key, 12-byte nonce and AAD. The appended 16-byte tag is required. `open_authenticated` returns `None` on authentication failure. Assign a unique nonce to each encryption under one key.

Hashes, HMAC and PBKDF2 use CPython's library backends. HKDF composes the HMAC interface with a bounded loop. AES uses the pinned cryptography wheel. The consumer prints the actual OpenSSL versions. CPython byte strings follow managed object lifetimes.

```sh
python -B src/crypto/providers/extended/python/check.py src/crypto/providers/extended/vectors.txt
```

請依上層指引安裝固定版本的 Python provider。輸入使用 `bytes`，輸出是獨立位元組，GCM 認證失敗不會提供明文。
