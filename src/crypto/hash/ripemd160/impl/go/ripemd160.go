// Package ripemd160 exposes the ripemd160 byte-oriented profile.
package ripemd160

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Digest executes the ripemd160 profile with its fixed parameters.
func Digest(input []byte) ([]byte, error) {
    return interop.Run(3, nil, input, nil, 0, 0)
}
