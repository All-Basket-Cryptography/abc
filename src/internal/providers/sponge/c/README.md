# C sponge profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

Include the header in the selected algorithm's `impl/c` directory and link
[`sponge.c`](sponge.c) and the portable [Keccak core](../../../../crypto/hash/keccak-p1600/impl/c/README.md).
The API takes byte spans and caller-owned output storage. A zero-length input
may have a null pointer. Pass a writable 32-byte array to Ascon-Hash256.

The KAT builds the native code with Clang and calls the public headers for
each row. The benchmark times repetitions inside native code.

```sh
python -B src/internal/providers/sponge/c/check.py --ubsan src/internal/providers/sponge/vectors.txt
python -B src/internal/providers/sponge/c/check.py --benchmark
```
