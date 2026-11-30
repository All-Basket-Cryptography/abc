# One-time password algorithms

[Cryptography catalog](../README.md) · [Qualification](../../../docs/plan/interop-qualification.md)

| Profile | Moving factor |
| --- | --- |
| [HOTP-SHA1](hotp-sha1/README.md) | Unsigned 64-bit event counter. |
| [TOTP-SHA1](totp-sha1/README.md) · [TOTP-SHA256](totp-sha256/README.md) · [TOTP-SHA512](totp-sha512/README.md) | Unsigned Unix seconds, divided into 30-second intervals from epoch zero. |

Choose the digest and decimal width at enrollment. The API accepts keys of
at least 16 bytes and returns 6, 7 or 8 ASCII digits. [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html) · [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)

```python
from importlib import import_module

totp = import_module("src.crypto.otp.totp-sha1.impl.python.abc_totp_sha1")
print(totp.generate(b"12345678901234567890", 59, 8).decode("ascii"))
# 94287082
```

The example uses the public test key. For enrolled credentials, use a secure
random secret and protect it at rest. Verification requires a suitable
constant-time comparison, a narrow clock or counter window, rate limiting,
and an atomic replay record managed by the application.

## Rust performance

TOTP-SHA1 verification prepares one HMAC state per request and reuses it
for every step in the allowed window. Candidate codes stay in fixed-size
buffers. The comparisons and earliest-match selection use constant-time
operations and visit every candidate. HOTP and TOTP generation also use a
fixed-size HMAC tag buffer and allocate the returned code only.

Run the public-API benchmark with Rust 1.92 from the repository root.
On Windows, load the [ABC build environment](../../../tools/build/README.md#windows-local-storage)
first.

```sh
cargo +1.92.0 run --locked --release --manifest-path src/internal/providers/interop/rust/Cargo.toml -p abc-interop-vectors --example otp_benchmark
```

On Windows x64 with an Intel Core i7-12700K, five alternating pairs of
release runs with `-C target-cpu=native` compared the same harness against
baseline `f1442f8` and the optimized code. Each run executed 200,000 calls
per case with a public test secret. Verification used six digits and
checked the current step and its two adjacent steps.

| Operation | Baseline (ns/op) | Prepared and stack-buffered (ns/op) |
| --- | ---: | ---: |
| TOTP-SHA1 verification, matching code | 708.0 | 487.9 |
| TOTP-SHA1 verification, rejected code | 710.2 | 479.5 |
| HOTP-SHA1 generation | 209.0 | 205.0 |
| TOTP-SHA1 generation | 207.8 | 200.2 |
| TOTP-SHA256 generation | 216.5 | 214.1 |
| TOTP-SHA512 generation | 712.3 | 709.4 |

The measurements characterize these workloads and this machine. The
optimization preserves the RFC test vectors and returns the earliest step
when two candidates match. [Benchmark methodology](../../../tools/benchmarks/README.md) · [Interop model](../../internal/providers/interop/spec/README.md)
