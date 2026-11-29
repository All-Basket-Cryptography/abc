# AES AEAD in Python

[Provider index](../README.md) · [Implementation](core.py) · [Provider wheel](../../python/README.md)

The entry points use the pinned cryptography `AESCCM` and `AESGCM`
implementations. Inputs are immutable `bytes`. Seal returns ciphertext
followed by a 16-byte tag. `open_authenticated` returns plaintext after tag
verification or `None` on failure. Allocate a unique 12-byte nonce for every
encryption under each key. Provider allocations and Python object lifetime
are separate from the result semantics.

```sh
python -B src/crypto/providers/aes-aead/python/check.py src/crypto/providers/aes-aead/vectors.txt
```

The checker reports the OpenSSL version loaded by the Python provider.
