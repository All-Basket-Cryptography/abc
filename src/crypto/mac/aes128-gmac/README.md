# AES-128 GMAC

[Message authentication](../README.md) · [SDKs](impl/README.md) · [Qualification and benchmarks](../../../../docs/plan/aes-mode-extensions-qualification.md)

Authenticate public or separately protected data under a 16-byte
key and a unique 12-byte nonce. The SDK produces or verifies a full
16-byte tag. Use one nonce namespace across GCM and GMAC if they share
a key. This profile provides integrity and authenticity for the
associated data. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)
