// Package hmacsha512256 exposes the hmac-sha512-256 byte-oriented profile.
package hmacsha512256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha512-256 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(10, key, input, nil, 0, 0)
}
