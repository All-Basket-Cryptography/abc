# XChaCha provider for Python

[XChaCha portfolio](../README.md) · [Shared core](core.py) · [Qualification](../../../../../docs/plan/xchacha-qualification.md)

Use [XChaCha20](../../../../crypto/cipher/xchacha20/impl/python/abc_xchacha20.py) for `xor(key, nonce, counter, input)` and [XChaCha20-Poly1305](../../../../crypto/aead/xchacha20-poly1305/impl/python/abc_xchacha20_poly1305.py) for `seal(key, nonce, aad, plaintext)` and `open_authenticated`. Inputs are `bytes` and the initial counter is a uint32 value. Seal returns the packet with the appended 16-byte tag. Open returns `None` on authentication failure.

The shared HChaCha20 implementation uses Python with OpenSSL through the [pinned cryptography provider](../../python/README.md). Invalid inputs raise `TypeError` or `ValueError`.

```sh
python -B src/internal/providers/xchacha/python/check.py src/internal/providers/xchacha/vectors.txt
```
