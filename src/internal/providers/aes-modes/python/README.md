# Python AES modes

[Shared profiles](../README.md) · [Cipher family](../../../../crypto/cipher/README.md)

Import the named profile's `impl/python/abc_*.py` module from an ABC checkout.
The provider expects immutable `bytes`, returns `bytes` and raises
`ValueError` for rejected profile inputs or ciphertext. Python cryptography
50.0.2 supplies CBC, CTR, XTS, CMAC, SIV, and the key-wrap operations.
[AES ciphers](https://cryptography.io/en/50.0.2/hazmat/primitives/symmetric-encryption/) · [AES-SIV](https://cryptography.io/en/50.0.2/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESSIV) · [Key wrapping](https://cryptography.io/en/50.0.2/hazmat/primitives/keywrap/)

```sh
python -B src/internal/providers/aes-modes/python/check.py src/internal/providers/aes-modes/vectors.txt
python -B src/internal/providers/aes-modes/python/check.py src/internal/providers/aes-modes/vectors.txt --bench
```

The timing rows report sealing or authentication for the same payload sizes
as the JavaScript and TypeScript tests.
