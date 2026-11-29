# Go key derivation profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

Pass a separate caller-owned output buffer with the requested number of bytes.
The fixed-info and shared-info inputs are opaque. Assemble any required output
length encoding and application context according to the containing protocol.
The TLS entry points implement HKDF-Expand-Label and accept a hash-length
secret already obtained from the TLS key schedule. [RFC 9846 §7.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)

The [Go crypto module](../../../../crypto/go.mod) provides an importable
package under each profile's `impl/go` directory. For a consumer in a
separate local module, add the ABC module to the workspace.

```sh
go work init . /path/to/abc/src/crypto
```

The `Derive` functions fill the destination slice and return an error for
arguments outside the supported profiles. The provider uses Go's standard
SHA/HMAC implementations and the [Go KMAC backend](../../sponge/go/README.md).

Run from the repository root with Go 1.27.4.

```sh
go test -C src/crypto -count=1 -v ../../tools/compatibility/portfolio/go/key_derivation_test.go
go test -C src/crypto -run '^$' -bench . -benchtime=25ms ../../tools/compatibility/portfolio/go/key_derivation_test.go
```
