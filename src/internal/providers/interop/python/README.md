# Python interoperability profiles

[Profile catalog](../README.md)

Import the selected profile's `impl/python/abc_*.py` module from the
checkout. It takes immutable `bytes` inputs and returns `bytes`.
Python 3.13 uses standard-library `hashlib` and `hmac` with an
OpenSSL provider that exposes SM3 and RIPEMD-160. The shared provider
implements HKDF framing and OTP integer conversion. Keccak-256 uses
ABC's existing byte sponge. [Python hashlib](https://docs.python.org/3.13/library/hashlib.html) · [Python hmac](https://docs.python.org/3.13/library/hmac.html) · [Keccak core](../../../../crypto/hash/keccak-p1600/impl/python/README.md)

OTP takes an integer counter or Unix-second timestamp and emits ASCII
digits as bytes. Invalid parameters raise `ValueError`. A non-byte
input raises `TypeError`.

```sh
python -B src/internal/providers/interop/python/check.py src/internal/providers/interop/vectors.txt
python -B src/internal/providers/interop/python/check.py src/internal/providers/interop/vectors.txt --bench
```
