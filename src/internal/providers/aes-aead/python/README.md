# AES AEAD provider for Python

[AES authenticated encryption](../README.md) · [Shared core](core.py) · [Provider wheel](../../python/README.md)

Select the algorithm's module, such as [AES-128-CCM](../../../../crypto/aead/aes128-ccm/impl/python/abc_aes128_ccm.py), and call `seal(key, nonce, aad, plaintext)` or `open_authenticated` with the same key, nonce, associated data and packet. Inputs are `bytes`. Seal returns ciphertext followed by a full 16-byte tag. Authentication failure returns `None`.

Use a unique 12-byte nonce for each encryption under a key. The selected algorithm fixes the key width and payload limit. The core uses the pinned cryptography `AESCCM` and `AESGCM` implementations. Provider allocations and Python object lifetime have separate evidence.

```sh
python -B src/internal/providers/aes-aead/python/check.py src/internal/providers/aes-aead/vectors.txt
```
