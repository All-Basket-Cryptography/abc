# AES-192 CBC-CS3

[Block and stream ciphers](../README.md) · [SDKs](impl/README.md) · [Qualification and benchmarks](../../../../docs/plan/aes-mode-extensions-qualification.md)

Encrypt or decrypt at least 16 bytes using a 24-byte key
and a fresh, unpredictable 16-byte IV. The ciphertext has exactly the
input length. A single full block uses CBC with the supplied IV.
The final full ciphertext block precedes the penultimate segment, including when both are full blocks.
Use the profile when a protocol requires this exact ciphertext format
and supplies separate authentication. [NIST CBC-CS addendum](https://csrc.nist.gov/pubs/sp/800/38/a/sup/final)
