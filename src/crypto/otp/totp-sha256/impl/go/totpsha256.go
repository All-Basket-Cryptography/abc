// Package totpsha256 exposes the totp-sha256 byte-oriented profile.
package totpsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go"

// Generate executes the totp-sha256 profile with its fixed parameters.
func Generate(key []byte, unixSeconds uint64, digits int) ([]byte, error) {
    return interop.Run(15, key, nil, nil, unixSeconds, digits)
}
