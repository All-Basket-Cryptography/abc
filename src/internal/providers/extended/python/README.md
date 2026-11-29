# Extended Python providers

[Extended portfolio](../README.md) · [Shared core](core.py) · [Qualification](../../../../../docs/plan/extended-qualification.md)

Import the module in the algorithm directory, such as [SHA-224](../../../../crypto/hash/sha224/impl/python/abc_sha224.py) or [AES-128-GCM](../../../../crypto/aead/aes128-gcm/impl/python/abc_aes128_gcm.py). The algorithm fixes the profile and exposes only its operations. Inputs are `bytes`.

Hashes, HMAC, and PBKDF2 use CPython's library backends. HKDF composes HMAC with a bounded loop. AES operations load the [pinned cryptography wheel](../../python/README.md). CPython byte strings follow managed object lifetimes.

AES-128-GCM packets append a 16-byte tag. `open_authenticated` returns `None` on authentication failure. Use a unique 12-byte nonce for each encryption under a key.

```sh
python -B src/internal/providers/extended/python/check.py src/internal/providers/extended/vectors.txt
```

Append a profile ID to select its vector rows. The checker calls the algorithm's public module.
