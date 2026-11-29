# JavaScript AES modes

[Shared profiles](../README.md) · [Cipher family](../../../../crypto/cipher/README.md)

Import the selected profile from its `impl/javascript/index.mjs` entry. Inputs
are `Uint8Array` views. The result has fresh independent backing storage.
Node.js 24.12.0's OpenSSL provider executes the AES primitive, CBC, CTR, XTS,
and authenticated key wrapping. ABC composes CMAC and RFC 5297 SIV over the
provider's block and counter operations. SIV checks the synthetic IV before
returning plaintext. [Node crypto API](https://nodejs.org/docs/latest-v24.x/api/crypto.html) · [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)

CBC and CTR provide confidentiality. Protocols that accept untrusted ciphertext
need an external authentication layer with sound IV or counter handling. XTS
is for storage data units. Its tweak comes from the storage format.

```sh
node src/internal/providers/aes-modes/javascript/check.mjs src/internal/providers/aes-modes/vectors.txt
node src/internal/providers/aes-modes/javascript/check.mjs src/internal/providers/aes-modes/vectors.txt --bench
```

The runner imports the 20 public SDKs, checks their known answers, exercises
malformed inputs, and benchmarks sealing or authentication at three lengths.
