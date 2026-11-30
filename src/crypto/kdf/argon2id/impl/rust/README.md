# Portable Argon2id v1.3 in Rust

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [`abc-argon2id` crate](Cargo.toml) runs RFC 9106 lanes serially.
Create [`Parameters`](src/lib.rs) from memory KiB, passes and lanes
and size a caller-owned `Block` array with `workspace_blocks`.
`derive` takes the password, salt, optional secret and associated data,
and fills the caller's tag buffer. The workspace retains derived
material after use. Apply application cost caps and handle erasure.

## Password records

Enable the `phc` feature to hash and verify passwords stored as Argon2id
`v=19` PHC strings. `Policy::default()` generates records with 19,456 KiB,
two passes, one lane, a fresh 16-byte OS salt and a 32-byte tag.
`verify_password` admits at most 65,536 KiB, four passes and four lanes.
`verify_password_with_limits` accepts application-specific caps.
The wrapper parses the complete record, enforces caps before allocation,
compares equal-width tags with `abc_ct_eq::ct_eq`, and clears its owned
workspace and computed tag on return. [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)
· [PHC format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md)

```rust
use abc_argon2id::phc::{hash_password, needs_rehash, verify_password, Policy};

let policy = Policy::default();
let stored = hash_password(b"example password", &policy)?;
assert!(verify_password(b"example password", &stored)?);
assert!(!needs_rehash(&stored, &policy));
# Ok::<(), Box<dyn std::error::Error>>(())
```

Verification returns `Ok(false)` for the wrong password and an error
for malformed records or cost-limit violations. `needs_rehash` reports
whether the exact cost, salt width or tag width differs from the configured
generation policy. Apply migration after successful verification. Use
matching verification limits if the new generation policy exceeds the
defaults. The parser accepts 8–48 byte salts and 10–64 byte tags encoded
with canonical unpadded Base64. Application controls own login concurrency,
secret lifetimes and aggregate work.

For repeat verification, keep one `PasswordWorkspace` per bounded
blocking worker to reuse its allocation. Each worker uses its configured
`Limits`, retains room for the largest record it has verified, and clears
the used words on every return. Budget up to the configured memory limit
per worker and drop idle workspaces when the deployment needs to release
that memory. The functions above still release their memory after each call.

```rust
use abc_argon2id::phc::{Limits, PasswordWorkspace};

let mut worker = PasswordWorkspace::new(Limits::new(19_456, 2, 1));
let verified = worker.verify_password(password, stored_record)?;
```

[Argon2id PHC benchmarks](../../../../../../tools/benchmarks/README.md#argon2id-phc-benchmarks)

Tests cover RFC 9106 input with secret and associated data, rounded
memory and rejection without writes. [Lean bounds and differential
checks](../../spec/README.md) cover modeled memory and indexing.
Full BLAKE2b composition, matrix and source correctness remain open.

Run from the repository root with Rust 1.92.0.

```sh
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-argon2id
cargo +1.92.0 test --manifest-path tools/build/rust/Cargo.toml --locked --offline -p abc-argon2id --features phc
```
