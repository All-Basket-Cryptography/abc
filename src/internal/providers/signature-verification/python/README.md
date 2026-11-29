# Python signature verification

[Signature verification providers](../README.md) · [Public signature SDKs](../../../../crypto/signature/README.md)

The provider uses Python 3.13 and PyCA cryptography 50.0.2. The public
SDK functions accept `bytes` and return `bool`. PyCA imports the raw
RSA modulus or fixed-width SEC 1 point and performs the verification.

```sh
python -B src/internal/providers/signature-verification/python/check.py src/internal/providers/signature-verification/vectors.txt
```

Pass `--bench` for CSV output. [PyCA RSA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/) · [PyCA elliptic curves](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/)
