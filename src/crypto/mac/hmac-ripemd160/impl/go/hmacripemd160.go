// Package hmacripemd160 exposes the hmac-ripemd160 byte-oriented profile.
package hmacripemd160

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Authenticate executes the hmac-ripemd160 profile with its fixed parameters.
func Authenticate(key []byte, input []byte) ([]byte, error) {
    return interop.Run(7, key, input, nil, 0, 0)
}
