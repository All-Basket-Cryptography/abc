// Package pbkdf2hmacsha1 exposes the pbkdf2-hmac-sha1 byte-oriented profile.
package pbkdf2hmacsha1

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Derive executes the pbkdf2-hmac-sha1 profile with its fixed parameters.
func Derive(password []byte, salt []byte, iterations uint32, length int) ([]byte, error) {
    return interop.Run(17, password, salt, nil, uint64(iterations), length)
}
