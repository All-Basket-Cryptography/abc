// Package tls13expandlabelsha384 exposes the tls13-expand-label-sha384 derivation profile.
package tls13expandlabelsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, label, context, output []byte) error {
	return keyderivation.TLS13ExpandLabel(keyderivation.SHA384, secret, label, context, output)
}
