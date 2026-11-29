// Package pbkdf2hmacsha512 exposes the pbkdf2-hmac-sha512 profile for Go.
package pbkdf2hmacsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// MaxOutputBytes is the largest permitted derived output length.
const MaxOutputBytes = extended.MaxPBKDF2Output

// ErrLength reports an iteration count or output length outside the profile limit.
var ErrLength = extended.ErrLength

// Derive runs PBKDF2 with the supplied password bytes and work factor.
func Derive(password, salt []byte, iterations, length int) ([]byte, error) {
	return extended.Derive(extended.PBKDF2SHA512, password, salt, nil, iterations, length)
}
