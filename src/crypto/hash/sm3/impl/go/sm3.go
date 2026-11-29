// Package sm3 exposes the sm3 byte-oriented profile.
package sm3

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Digest executes the sm3 profile with its fixed parameters.
func Digest(input []byte) ([]byte, error) {
    return interop.Run(2, nil, input, nil, 0, 0)
}
