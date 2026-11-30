# Rust operating-system entropy

[`abc-os-rng` manifest](Cargo.toml) · [Operating-system entropy](../../README.md)

`fill(&mut [u8])` fills a caller's buffer and clears it on an entropy
error. `array::<N>()` returns a `Zeroizing<[u8; N]>`. The pinned
getrandom backend supplies the host entropy and returns errors to the
caller. [getrandom targets](https://docs.rs/getrandom/0.3.4/getrandom/#supported-targets)

`string_from_alphabet(alphabet, length)` produces a `String` from
distinct ASCII symbols. Rejected bytes fall outside the largest initial
range divisible by the alphabet size. Every accepted symbol therefore
has the same number of possible byte draws. A one-symbol alphabet
provides zero bits of entropy. Callers retain ownership of returned strings.

```rust
let token = abc_os_rng::array::<32>()?;
let recovery = abc_os_rng::string_from_alphabet(b"23456789ABCDEFGHJKLMNPQRSTUVWX", 15)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```
