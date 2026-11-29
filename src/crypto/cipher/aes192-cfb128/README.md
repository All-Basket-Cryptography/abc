# AES-192 CFB128

[Block and stream ciphers](../README.md) · [SDKs](impl/README.md) · [Qualification and benchmarks](../../../../docs/plan/aes-mode-extensions-qualification.md)

Encrypt or decrypt with a 24-byte key and a 16-byte IV.
The input length must be a multiple of 16 bytes. Use a fresh, unpredictable IV.
The ciphertext has the input length. Use the profile when a protocol
requires the specified mode and supplies separate authentication.
[NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)
