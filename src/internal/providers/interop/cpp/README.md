# C++ interop provider

[Interop profiles](../README.md) · [C++ adapter](interop.hpp) · [C dependencies](../c/README.md)

The public C++20 SDKs take byte spans and return owned byte vectors. The
adapter calls the common C ABI. It reports invalid parameters through
`std::invalid_argument` and provider failures through `std::runtime_error`.
Link `interop.cpp` alongside both C sources and libcrypto. The C and C++
consumer checks share the same published and supplemental vectors and check
invalid OTP and KDF parameters.

```sh
python -B -m tools.compatibility.portfolio.interop_native --language cpp --ubsan
python -B -m tools.compatibility.portfolio.interop_native --language cpp --benchmark
```
