# Extended Go profiles

[Extended profiles](../README.md) · [Go public API](extended.go) · [BLAKE2s core](blake2s.go)

The Go module uses pinned Go 1.27.4 standard library hash, HMAC, KDF and AES
APIs. The BLAKE2s-256 leaf is a dependency-free sequential unkeyed implementation
of RFC 7693 with a 32-byte digest. It retains the last 64-byte block for the
final compression flag, including when the message is an exact block multiple.
[RFC 7693 §3](https://www.rfc-editor.org/rfc/rfc7693.html#section-3) · [Go standard library SHA-3](https://pkg.go.dev/crypto/sha3)

Select an exported `Profile` and call `Digest`, `Authenticate`, `Derive`, or
`Block`. AES-128-GCM uses `Seal` and `Open` with a 16-byte key, 12-byte nonce
and the appended 16-byte tag. Supply a unique nonce for every seal operation
under the same key. `Open` returns a nil result with `ErrAuthentication`
for a failed tag. `Derive` accepts raw password bytes for PBKDF2 and applies
the specified representation bound on output size.

```sh
go test -C src/crypto/providers/extended/go -count=1 -v .
```

The harness reads the shared fixture by default. Set `ABC_EXTENDED_FIXTURE`
to a different fixture path or `ABC_EXTENDED_PROFILE` to replay one profile.
The Go 1.27.4 Windows amd64 run verified all 112 shared vectors and parameter
rejection tests with the default Go runtime provider configuration.
Separate evidence is needed for target timing and source refinement of
the BLAKE2s compression and language provider path.

Go 入口使用標準函式庫的雜湊、HMAC、KDF 與 AES。BLAKE2s
另有本地 Go 壓縮核心，涵蓋最後一個完整區塊的處理。AES-GCM
驗證失敗時回傳錯誤及空結果。重跑可從模組的測試入口選擇完整或
單一方案。
