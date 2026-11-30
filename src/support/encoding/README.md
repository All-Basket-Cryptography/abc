# Canonical byte encodings

[Cryptographic utilities](../README.md) · [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html)

The Rust `abc-encoding` crate exposes explicit encodings for transferring
binary data through text formats. The protocol determines the alphabet and
padding policy.

| Constant | Alphabet | Padding |
| --- | --- | --- |
| `BASE64` | Standard Base64 with `+` and `/` | Required when the final block is short |
| `BASE64_NO_PAD` | Standard Base64 with `+` and `/` | Omitted |
| `BASE64_URL` | URL-safe Base64 with `-` and `_` | Required when the final block is short |
| `BASE64_URL_NO_PAD` | URL-safe Base64 with `-` and `_` | Omitted |
| `BASE32` | Uppercase letters and digits `2`–`7` | Required when the final block is short |
| `BASE32_NO_PAD` | Uppercase letters and digits `2`–`7` | Omitted |
| `HEX` | Lowercase hexadecimal | Omitted |

```rust
use abc_encoding::{BASE32, BASE64_URL_NO_PAD, HEX};

assert_eq!(BASE32.encode(b"f"), "MY======");
assert_eq!(BASE64_URL_NO_PAD.decode("-_8").unwrap(), [0xfb, 0xff]);
assert_eq!(HEX.encode(&[0xfb, 0xff]), "fbff");
```

`decode` accepts byte or string inputs and returns an owned byte buffer.
It enforces the selected alphabet, case, padding policy, and zero unused
bits. Padding must end the input. Decoders reject whitespace and any
second encoded block following padding. Complete unpadded blocks need no
padding in either form. Hexadecimal requires exactly two lowercase
digits per byte.

The crate uses `no_std` with `alloc` and the pinned `data-encoding`
provider. The tests cover the RFC 4648 vectors, the different Base64
alphabets, and rejection of invalid or ambiguous encodings.
[RFC 4648 canonical encoding](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.5)

```sh
cargo +1.92.0 test --locked --manifest-path src/support/encoding/impl/rust/Cargo.toml
```
