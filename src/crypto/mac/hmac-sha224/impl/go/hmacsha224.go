// Package hmacsha224 exposes the hmac-sha224 byte-oriented profile.
package hmacsha224

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha224 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(8, key, input, nil, 0, 0)
}
