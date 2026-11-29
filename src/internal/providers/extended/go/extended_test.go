package extended

import (
	"errors"
	"testing"
)

func TestInputBoundaries(t *testing.T) {
	_, err := Digest(SHA224, nil, 27)
	if !errors.Is(err, ErrLength) {
		t.Fatal("fixed digest accepted a truncated output")
	}
	_, err = Derive(HKDFSHA384, nil, nil, nil, 0, 255*48+1)
	if !errors.Is(err, ErrLength) {
		t.Fatal("HKDF accepted more than 255 blocks")
	}
	_, err = Derive(PBKDF2SHA512, nil, nil, nil, 0, 16)
	if !errors.Is(err, ErrLength) {
		t.Fatal("PBKDF2 accepted zero iterations")
	}
	key, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := Open(key, nonce, nil, make([]byte, 15)); !errors.Is(err, ErrLength) {
		t.Fatal("short ciphertext tag accepted")
	}
	if _, err := Seal(key, nonce[:11], nil, nil); !errors.Is(err, ErrLength) {
		t.Fatal("invalid nonce accepted")
	}
}
