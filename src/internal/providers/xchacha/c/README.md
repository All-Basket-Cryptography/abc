# XChaCha20 and XChaCha20-Poly1305 in C

[Provider index](../README.md) · [Public C11 header](xchacha.h) · [Shared vectors](../vectors.txt) · [OpenSSL development setup](../../extended/c/README.md)

The C11 implementation derives a 32-byte subkey using HChaCha20 and the first
16 bytes of the 24-byte nonce. OpenSSL 3 EVP processes the raw ChaCha20 stream
or the RFC 8439 ChaCha20-Poly1305 construction. The raw EVP IV combines an
eight-byte little-endian counter with the nonce suffix. The input cap and
counter check keep every used counter in the 32-bit IETF interval, where the
upper four counter bytes are zero. AEAD uses the 12-byte IETF nonce formed
by four zero bytes and the same eight-byte suffix.

`abc_xchacha20_xor` takes an explicit initial block counter. The raw stream
provides confidentiality only. Use distinct nonces for each message under a
key, and separate keys for raw and AEAD use. `abc_xchacha20_poly1305_seal`
emits ciphertext followed by the full 16-byte tag. Its matching `open` operation
copies plaintext after authenticating the tag and AAD. Authentication failure
has its own status. All three operations preserve the destination on error and
accept overlap, including in-place processing, by using private storage that is
cleared before release. This costs an additional buffer and copy. The raw and
AAD limits are 2,147,483,647 bytes, and the AEAD plaintext limit is 2,147,483,631
bytes. Apply smaller application limits for untrusted data where appropriate.

```sh
python -B src/internal/providers/xchacha/c/check.py --language c --ubsan
```

The checker builds C11 with Clang's undefined-behavior sanitizer and prints the
OpenSSL version found at runtime. It tests exact ciphertext and tags, the last
admitted raw counter block, failed-open output preservation, and overlapping
buffers. Provider binary timing and resource use depend on the deployment build.

[XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) · [OpenSSL EVP ChaCha20](https://docs.openssl.org/3.5/man3/EVP_chacha20/)
