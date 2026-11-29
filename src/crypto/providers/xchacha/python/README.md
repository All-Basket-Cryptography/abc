# XChaCha in Python

[Provider and vectors](../README.md) · [Pinned Python setup](../../python/README.md) · [Qualification](../../../../../docs/plan/xchacha-qualification.md)

[`core.py`](core.py) exports `xor(key, nonce, counter, data)`, `seal(key, nonce, aad, plaintext)` and `open_authenticated(key, nonce, aad, packet)`. Byte inputs use the built-in `bytes` type so validation and the cryptographic provider see identical lengths and bytes. The counter is a Python integer in uint32 range. Authentication failure returns `None`, and invalid arguments raise `TypeError` or `ValueError`. HChaCha20 runs in Python and the inner operations use OpenSSL via `cryptography`.

```sh
python -B src/crypto/providers/xchacha/python/check.py src/crypto/providers/xchacha/vectors.txt
```

介面接受不可變 `bytes`，串流計數器使用 `int`。認證失敗回傳 `None`，無效參數則拋出例外。上方測試可驗證本機套件的輸出與共用向量吻合。
