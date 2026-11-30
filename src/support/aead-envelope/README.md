# AEAD envelope

[Cryptographic utilities](../README.md) · [Authenticated encryption](../../crypto/aead/README.md)

The ABC AEAD envelope encodes an algorithm suite, nonce, ciphertext, and
authentication tag. The exact header bytes form the associated data for
encryption and verification. The Rust crate uses caller-owned buffers and
parses borrowed bytes without allocation.

## Version 1 wire format

| Offset | Field | Encoding |
| --- | --- | --- |
| 0 | Magic | Four bytes, ASCII `ABCA` |
| 4 | Version | One byte, `0x01` |
| 5 | Suite | One byte from the table below |
| 6 | Nonce | Fixed width for the selected suite |
| After nonce | Ciphertext | All remaining bytes up to the tag. It may be empty. |
| Final 16 bytes | Tag | Full AEAD authentication tag |

| Suite byte | AEAD | Nonce bytes |
| --- | --- | ---: |
| `0x01` | AES-128-GCM | 12 |
| `0x02` | AES-256-GCM | 12 |
| `0x03` | IETF ChaCha20-Poly1305 | 12 |
| `0x04` | XChaCha20-Poly1305 | 24 |

One complete byte slice carries one envelope. The header starts at the magic
and ends after the nonce. Use that entire sequence as the AEAD associated
data, alongside the nonce supplied through the primitive's nonce parameter.
These bytes are public. Use the nonce only once per key, and enforce the
selected primitive's input bounds. [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html#section-2.1)

## Use the Rust API

[Rust crate](impl/rust/Cargo.toml)

Create a `Header` for the chosen suite and nonce. Pass its
`authenticated_header()` bytes to the AEAD, then call `encode` with
the resulting ciphertext and full tag. The size returned by `encoded_len`
includes the header and tag.

```rust
use abc_aead_envelope::{Envelope, Header, Suite};

fn frame(
    key: &[u8; 32],
    nonce: &[u8; 12],
    data: &mut [u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let header = Header::new(Suite::ChaCha20Poly1305, nonce)?;
    let tag = abc_chacha20_poly1305::seal_in_place(key, nonce, header.authenticated_header(), data)?;
    let mut packet = vec![0; header.encoded_len(data.len())?];
    header.encode(data, &tag, &mut packet)?;
    Ok(packet)
}

fn unframe(
    key: &[u8; 32],
    packet: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let envelope = Envelope::parse(packet)?;
    if envelope.suite() != Suite::ChaCha20Poly1305 {
        return Err("unexpected AEAD suite".into());
    }
    let nonce: &[u8; 12] = envelope.nonce().try_into()?;
    let mut data = envelope.ciphertext().to_vec();
    abc_chacha20_poly1305::open_in_place(
        key, nonce, envelope.authenticated_header(), &mut data, envelope.tag(),
    )?;
    Ok(data)
}
```

Parsing rejects unknown magic, versions and suites, and envelopes too short
to contain the suite's nonce and tag. It establishes structure. The AEAD
establishes authenticity using the borrowed header, ciphertext and tag.
Apply the caller's allowed suites when selecting a primitive and return
plaintext only after successful AEAD verification.

## Test evidence

The tests reconstruct envelope bytes independently generated with PyCA
cryptography 50.0.2 for AES-GCM and IETF ChaCha20-Poly1305, and RustCrypto
chacha20poly1305 0.10.1 for XChaCha20-Poly1305. They also check empty payloads,
truncation, output bounds and rejection of an altered authenticated suite byte.

```sh
cargo +1.92.0 test --locked --manifest-path src/support/aead-envelope/impl/rust/Cargo.toml
```
