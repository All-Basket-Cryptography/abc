// Package hmacsha512224 exposes the hmac-sha512-224 byte-oriented profile.
package hmacsha512224

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha512-224 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(9, key, input, nil, 0, 0)
}
