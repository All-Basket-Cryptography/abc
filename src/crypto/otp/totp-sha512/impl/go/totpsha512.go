// Package totpsha512 exposes the totp-sha512 byte-oriented profile.
package totpsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Generate executes the totp-sha512 profile with its fixed parameters.
func Generate(key []byte, unixSeconds uint64, digits int) ([]byte, error) {
    return interop.Run(16, key, nil, nil, unixSeconds, digits)
}
