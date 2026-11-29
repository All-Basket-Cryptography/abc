# One-time password algorithms

[Cryptography catalog](../README.md) · [Qualification](../../../docs/plan/interop-qualification.md)

| Profile | Moving factor |
| --- | --- |
| [HOTP-SHA1](hotp-sha1/README.md) | Unsigned 64-bit event counter. |
| [TOTP-SHA1](totp-sha1/README.md) · [TOTP-SHA256](totp-sha256/README.md) · [TOTP-SHA512](totp-sha512/README.md) | Unsigned Unix seconds, divided into 30-second intervals from epoch zero. |

Choose the digest and decimal width at enrollment. The API accepts keys of
at least 16 bytes and returns 6, 7 or 8 ASCII digits. [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html) · [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)

```python
from importlib import import_module

totp = import_module("src.crypto.otp.totp-sha1.impl.python.abc_totp_sha1")
print(totp.generate(b"12345678901234567890", 59, 8).decode("ascii"))
# 94287082
```

The example uses the public test key. For enrolled credentials, use a secure
random secret and protect it at rest. Verification requires a suitable
constant-time comparison, a narrow clock or counter window, rate limiting,
and an atomic replay record managed by the application.
