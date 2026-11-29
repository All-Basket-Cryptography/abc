# Extended Go profiles

[Extended profiles](../README.md) · [Backend source](extended.go) · [BLAKE2s implementation](../../../../crypto/hash/blake2s/impl/go/README.md)

The Go module uses pinned Go 1.27.4 standard library hash, HMAC, KDF and AES
APIs. The BLAKE2s-256 profile has its own dependency-free implementation.
[Go standard library SHA-3](https://pkg.go.dev/crypto/sha3)

The [per-algorithm Go packages](../README.md) expose fixed profiles.
AES-128-GCM uses `Seal` and `Open` with a 16-byte key, 12-byte nonce
and the appended 16-byte tag. Supply a unique nonce for every seal operation
under the same key. `Open` returns a nil result with `ErrAuthentication`
for a failed tag. `Derive` accepts raw password bytes for PBKDF2 and applies
the specified representation bound on output size.

```sh
go test -C src/crypto -count=1 -v ../../tools/compatibility/portfolio/go/extended_test.go
go test -C src/internal/providers/extended/go -count=1 -v .
```

The harness reads the shared fixture by default. Set `ABC_EXTENDED_FIXTURE`
to a different fixture path or `ABC_EXTENDED_PROFILE` to replay one profile.
The Go 1.27.4 Windows amd64 run verified all 112 shared vectors and parameter
rejection tests with the default Go runtime provider configuration.
Separate evidence is needed for target timing and source refinement of
the BLAKE2s compression and language provider path.
