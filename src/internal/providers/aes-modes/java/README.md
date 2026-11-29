# Java AES modes provider

[Shared AES modes](../README.md)

The Java SDK facades compile against JDK 17. JCE supplies AES block operations,
CBC, CTR, AES-KW and AES-KWP. The shared provider composes CMAC, SIV and XTS
over AES block operations and CTR. SIV compares full tags before returning the
plaintext. XTS covers full and partial data units with ciphertext stealing.

From the checkout root, run the independent consumer against the shared
known-answer corpus. Add `--bench` to emit per-profile CSV timings.

```sh
python -B src/internal/providers/aes-modes/java/check.py --language java
```
