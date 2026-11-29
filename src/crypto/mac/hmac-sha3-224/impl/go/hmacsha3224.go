// Package hmacsha3224 exposes the hmac-sha3-224 byte-oriented profile.
package hmacsha3224

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sha3-224 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(11, key, input, nil, 0, 0)
}
