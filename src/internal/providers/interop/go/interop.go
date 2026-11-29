// Package interop supplies fixed byte-oriented interoperability profiles.
package interop

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"

	"github.com/emmansun/gmsm/sm3"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ripemd160"
	legacysha3 "golang.org/x/crypto/sha3"
)

var ErrInvalidInput = errors.New("invalid interoperability profile input")

const maxSize = 1<<31 - 1

func digest(id int) func() hash.Hash {
	switch id {
	case 1, 5, 13, 14, 17:
		return sha1.New
	case 2, 6, 20:
		return sm3.New
	case 3, 7:
		return ripemd160.New
	case 4:
		return legacysha3.NewLegacyKeccak256
	case 8:
		return sha256.New224
	case 9:
		return sha512.New512_224
	case 10:
		return sha512.New512_256
	case 11:
		return func() hash.Hash { return sha3.New224() }
	case 12:
		return func() hash.Hash { return sha3.New384() }
	case 15:
		return sha256.New
	case 16:
		return sha512.New
	case 18:
		return func() hash.Hash { return sha3.New256() }
	case 19:
		return func() hash.Hash { return sha3.New512() }
	default:
		return nil
	}
}

func generate(newDigest func() hash.Hash, key []byte, counter uint64, digits int) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], counter)
	mac := hmac.New(newDigest, key)
	mac.Write(encoded[:])
	tag := mac.Sum(nil)
	offset := tag[len(tag)-1] & 15
	value := binary.BigEndian.Uint32(tag[offset:offset+4]) & 0x7fffffff
	clear(tag)
	out := make([]byte, digits)
	for index := len(out) - 1; index >= 0; index-- {
		out[index] = '0' + byte(value%10)
		value /= 10
	}
	return out
}

// Run dispatches a fixed profile from an algorithm-owned facade.
func Run(id int, key, input, context []byte, factor uint64, size int) ([]byte, error) {
	newDigest := digest(id)
	if newDigest == nil || len(key) > maxSize || len(input) > maxSize ||
		len(context) > maxSize || size < 0 || size > maxSize {
		return nil, ErrInvalidInput
	}
	switch {
	case id <= 4:
		state := newDigest()
		state.Write(input)
		return state.Sum(nil), nil
	case id <= 12:
		mac := hmac.New(newDigest, key)
		mac.Write(input)
		return mac.Sum(nil), nil
	case id <= 16:
		if len(key) < 16 || size < 6 || size > 8 {
			return nil, ErrInvalidInput
		}
		if id != 13 {
			factor /= 30
		}
		return generate(newDigest, key, factor, size), nil
	case id == 17:
		if factor == 0 || factor > maxSize || size == 0 {
			return nil, ErrInvalidInput
		}
		return pbkdf2.Key(key, input, int(factor), size, newDigest), nil
	default:
		if size > 255*newDigest().Size() {
			return nil, ErrInvalidInput
		}
		output := make([]byte, size)
		if _, err := io.ReadFull(hkdf.New(newDigest, key, input, context), output); err != nil {
			return nil, err
		}
		return output, nil
	}
}
