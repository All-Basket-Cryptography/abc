# C key derivation profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

Pass a separate caller-owned output buffer with the requested number of bytes.
The fixed-info and shared-info inputs are opaque. Assemble any required output
length encoding and application context according to the containing protocol.
The TLS entry points implement HKDF-Expand-Label and accept a hash-length
secret already obtained from the TLS key schedule. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)

Include the profile header under its `impl/c` directory and link
[`key_derivation.c`](key_derivation.c) with OpenSSL 3's `libcrypto`, the
[C KMAC backend](../../sponge/c/README.md) and its Keccak core. Pass input
slices as `abc_kdf_input` values. A zero-length optional input may have a
null data pointer. Invalid arguments leave the output untouched.

Run from the repository root. On Windows, use the configured OpenSSL
headers and DLL pin from the repository's native provider setup.

```sh
python -B src/internal/providers/key-derivation/c/check.py --ubsan src/internal/providers/key-derivation/vectors.txt
python -B src/internal/providers/key-derivation/c/check.py --benchmark
```
