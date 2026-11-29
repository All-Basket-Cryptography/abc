# JavaScript ChaCha20

[Implementations](../README.md) · [Algorithm guide / 演算法指南](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#javascript)

`block` takes a 32-byte key, a 12-byte nonce and a 32-bit counter.
`applyKeystream` updates the supplied byte view after checking that the
counter range admits every block. The state words use unsigned 32-bit
typed-array arithmetic. The standalone stream cipher requires a
protocol that authenticates messages and assigns unique key/nonce
pairs. [RFC 8439 §2.3](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3)

```sh
node --test src/crypto/cipher/chacha20/impl/javascript/chacha20.test.mjs
```

The suite compares the RFC block vector and 144 OpenSSL ciphertexts.
It tests the final counter, rejected lengths and caller-buffer bounds.
An additional 48 cases cover unaligned output, partial words and overlapping
key, nonce and destination views at the counter limit. Complete words are
processed with little-endian `DataView` operations. Only the tail uses
individual byte writes. [Word model and scope](../../spec/ChaCha20WordOutput.lean)
Inputs are `Uint8Array` views backed by `ArrayBuffer`.
Full source refinement and runtime leakage qualification remain open.
