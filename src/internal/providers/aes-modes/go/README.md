# Go AES modes provider

[Profile and SDK index](../README.md)

Go 1.27 uses `crypto/aes` for the block permutation and `crypto/cipher`
for CBC and CTR. The shared Go core composes CMAC, SIV, KW, KWP and XTS;
the public entry points live in the individual profile packages.

The replay uses all 20 public Go APIs with published and differential test
vectors, then benchmarks the seal and authenticate operations.

```sh
python -B -m tools.compatibility.portfolio.aes_modes --languages go --output .abc/aes-modes-go --bench
```
