# Go sponge profiles

[Profile index](../README.md) · [Shared vectors](../vectors.txt)

The [Go crypto module](../../../../crypto/go.mod) exposes an importable
package under each algorithm's `impl/go` directory. For an independent Go
project working against a checkout, initialize a workspace from the consumer
module. If it already has a workspace, add the ABC module with `go work use`.

```sh
go work init . /path/to/abc/src/crypto
```

Call `Digest` for hashes and `Authenticate` for MACs. Supply the destination
slice to choose the output length. Ascon-Hash256 instead returns a
`[32]byte` value. The shared backend uses the same-language
[Keccak core](../../../../crypto/hash/keccak-p1600/impl/go/README.md).

Run conformance and benchmarks from the repository root with Go 1.27.4.

```sh
go test -C src/crypto -count=1 -v ../../tools/compatibility/portfolio/go/sponge_test.go
go test -C src/crypto -run '^$' -bench . -benchtime=25ms ../../tools/compatibility/portfolio/go/sponge_test.go
```
