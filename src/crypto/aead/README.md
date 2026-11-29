# Authenticated encryption with associated data

[Cryptography catalog](../README.md)

An AEAD profile encrypts a payload and authenticates both the resulting
ciphertext and associated data (AAD), such as a protocol record header. AAD
remains visible. The protocol selects the algorithm, nonce encoding, tag
placement and key lifetime. ABC's maintained profiles use a full 16-byte tag.
XChaCha20-Poly1305 uses a 24-byte nonce. The other profiles below use 12 bytes.
Their key widths and packet APIs are listed per profile.

| Profile | Selection considerations |
| --- | --- |
| [AES-256-GCM](aes256-gcm/README.md) | AES counter mode with GHASH. Choose this wire profile for peers that require GCM. Compare the documented hardware and portable routes on the deployment target. |
| [AES-128-GCM](aes128-gcm/README.md) · [AES-192-GCM](aes192-gcm/README.md) | GCM with the specified 128- or 192-bit AES key. Select the exact wire profile of the peer protocol. |
| [AES-128-CCM](aes128-ccm/README.md) · [AES-192-CCM](aes192-ccm/README.md) · [AES-256-CCM](aes256-ccm/README.md) | Counter mode with CBC-MAC. The one-shot profile formats the payload length before processing AAD. |
| [ChaCha20-Poly1305](chacha20-poly1305/README.md) | IETF AEAD with a software-friendly stream cipher and one-time authenticator. Evaluate this route when peers support it and efficient AES/GHASH instructions are unavailable. |
| [XChaCha20-Poly1305](xchacha20-poly1305/README.md) | HChaCha20 subkey derivation and a 24-byte nonce. Use the exact extended-nonce packet format selected by the application peers. |

Allocate nonces uniquely per key and enforce the protocol's message and
lifetime limits across processes, restarts and key rotation. Pass each open
operation the same AAD bytes as seal. Process the decrypted payload only on
success. Use the language guide to check provider dependencies, buffer
ownership, failure semantics and conformance on your target. Run
[compatibility tests](../../../tools/compatibility/portfolio/README.md)
and compare workloads using the
[benchmark guide](../../../tools/benchmarks/README.md). Each profile links
its verification evidence. The shared AES provider index describes the GCM
and CCM APIs by language. [AES AEAD implementations](../../internal/providers/aes-aead/README.md)
