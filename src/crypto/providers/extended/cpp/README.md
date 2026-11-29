# Extended C++ profiles

[Extended profiles](../README.md) · [C++ API](extended.hpp) · [C/OpenSSL backend](../c/README.md)

C++20 consumers use a scoped `Profile` enum, read-only byte spans, and owned
output. `digest`, `authenticate`, and `derive` expose the variable and
fixed-output families. `encrypt` and `decrypt` return a fixed AES block.
`seal` appends the 16-byte tag to the ciphertext, and `open` returns an empty
`std::optional` on tag rejection. Malformed parameters throw
`std::invalid_argument`. Other provider failures throw `std::runtime_error`.

The C++ adapter accepts byte ranges and owns output allocation and error
conversion. It links the [C provider](../c/extended.c) compiled in C mode
and the selected OpenSSL runtime. The linked provider and SDK output sizes
are identical to the C profile. The C++ vector executable tests the public
C++ API under these ownership and error contracts.

```sh
python -B src/crypto/providers/extended/c/check.py --language cpp --ubsan
```

Use the Windows x64 or Unix dependency setup in the [C build guide](../c/README.md).
The Windows x64 run used Clang 21.1.8, C++20 and OpenSSL 3.5.4 with undefined
behavior trapping. It passed 112 vectors over 20 profiles and the parameter
boundary checks. The typed API and vector results are compatible with
future source and platform qualification work.

C++20 公開介面使用 `std::span` 借閱輸入，由輸出容器擁有結果。
實際密碼運算由同一個 OpenSSL provider 串接，C++ 各自驗證錯誤轉換、
資料所有權與輸出語意，包含標籤錯誤時回傳空的 `std::optional`。
