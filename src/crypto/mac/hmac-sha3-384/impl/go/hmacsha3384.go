// Package hmacsha3384 exposes the hmac-sha3-384 byte-oriented profile.
package hmacsha3384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha3-384 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(12, key, input, nil, 0, 0)
}
