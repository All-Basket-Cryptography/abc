# C# AES modes provider

[Shared AES modes](../README.md)

The algorithm-owned C# facades use .NET 10. The shared provider composes CTR,
CMAC, SIV, RFC 3394 AES-KW and XTS over .NET AES. CBC and RFC 5649 AES-KWP
use framework operations. The provider validates the key and message domains
and uses fixed-time tag equality where it implements authentication itself.

Run the independent consumer against the shared corpus. Add `--bench` to
emit per-profile CSV timings.

```sh
python -B src/internal/providers/aes-modes/csharp/check.py
```
