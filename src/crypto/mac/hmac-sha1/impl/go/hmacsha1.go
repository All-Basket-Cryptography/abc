// Package hmacsha1 exposes the hmac-sha1 byte-oriented profile.
package hmacsha1

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha1 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(5, key, input, nil, 0, 0)
}
