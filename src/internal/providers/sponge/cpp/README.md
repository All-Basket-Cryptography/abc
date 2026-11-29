# C++ sponge profiles

[Algorithms](../README.md) · [Vectors](../vectors.txt)

Include the selected algorithm header under `impl/cpp/` and compile
[`sponge.cpp`](sponge.cpp) together with the portable
[Keccak implementation](../../../../crypto/hash/keccak-p1600/impl/cpp/keccak_p1600.cpp).
The interface accepts byte spans and returns a new vector. Ascon-Hash256
always returns 32 bytes. The tailored functions reject invalid parameters
with `std::invalid_argument`.

```sh
python -B src/internal/providers/sponge/cpp/check.py --ubsan
python -B src/internal/providers/sponge/cpp/check.py --benchmark
```
