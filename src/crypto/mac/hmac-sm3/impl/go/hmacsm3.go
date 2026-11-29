// Package hmacsm3 exposes the hmac-sm3 byte-oriented profile.
package hmacsm3

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-sm3 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(6, key, input, nil, 0, 0)
}
