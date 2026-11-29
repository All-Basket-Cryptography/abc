// Package keccak256 exposes the keccak-256 byte-oriented profile.
package keccak256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Digest executes the keccak-256 profile with its fixed parameters.
func Digest(input []byte) ([]byte, error) {
    return interop.Run(4, nil, input, nil, 0, 0)
}
