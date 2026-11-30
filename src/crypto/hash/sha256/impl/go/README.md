# Portable Go SHA-256

[Implementations](../README.md) · [Algorithm guide](../../README.md) · [Language index](../../../../../../docs/guides/languages.md#go)

ABC's independent research implementation uses Go word arithmetic and byte
encoding. It implements the padding, schedule, compression, and digest encoding
of FIPS 180-4 directly. `crypto/sha256` is used only by the tests as a separate
oracle. The implementation has no third-party module dependencies or native
library calls. [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

`Sum256` hashes one byte slice. A `Hasher` accepts successive `Update` calls, and
`Digest` returns the current digest while keeping the context open. `Reset`
starts a fresh message. The zero value is usable. Updates beyond the 64-bit
bit-length domain return `ErrMessageTooLong` before any state changes.

## Test evidence

Go 1.24.9 passed the suite on Windows amd64 and Windows 386. On Windows amd64,
`go vet` passed, statement coverage reached 98.4%, and a differential fuzz run
completed 10,000 cases using two workers. The suite checks four fixed digests,
1,945 two-chunk splits around padding and block boundaries, 512 deterministic
binary messages against Go's standard implementation, snapshot and reset
behavior, caller-buffer ownership, and the length-limit rejection path. The
limit test sets the internal counter directly.
[NIST worked examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf)
[RFC 6234 test vectors](https://www.rfc-editor.org/rfc/rfc6234.html#section-8.5)

The module supports Go 1.23.0 and later. Run from this module directory with `CGO_ENABLED=0`.

```sh
go test -count=1 -cover ./...
go vet ./...
go test -run '^$' -fuzz '^FuzzDifferential$' -fuzztime 10000x -parallel 2
```

The module is standalone research code. A checked correspondence from this Go
source to ABC's SHA-256 specification and release approval remain open.

## Public-input performance

The one-shot entry point shares compression and final padding with the
streaming context. Eight rounds rotate the operands through the same
round function with two updated words per call.

```sh
go test -C src/crypto/hash/sha256/impl/go -run '^$' -bench '^BenchmarkSHA256$' -benchtime=100ms -count=5 -cpu=1
```

Five runs per version alternated the baseline `f1442f8` and candidate
on Windows amd64, Go 1.23.12, and an Intel Core i7-12700K. Both used
the same benchmark harness, one runner thread and public zero-filled messages.

| Bytes | ABC baseline | ABC optimized | Go standard library |
| ---: | ---: | ---: | ---: |
| 32 | 199.4 ns | 185.1 ns | 51.12 ns |
| 64 | 381.5 ns | 350.6 ns | 84.72 ns |
| 4096 | 12.247 µs | 11.070 µs | 1.824 µs |

All operations measured zero heap allocations. The standard library
uses the target's accelerated provider when supported.
