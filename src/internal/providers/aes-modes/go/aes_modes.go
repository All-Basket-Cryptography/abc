// Package aesmodes implements the shared byte-oriented AES profiles.
package aesmodes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

var ErrInvalidInput = errors.New("invalid AES mode input")
var ErrAuthentication = errors.New("AES mode authentication failed")

const maxInput = 1<<31 - 33

type block = [16]byte

func xor(left, right block) (out block) {
	subtle.XORBytes(out[:], left[:], right[:])
	return out
}

func encrypt(c cipher.Block, input block) (out block) {
	c.Encrypt(out[:], input[:])
	return out
}

func decrypt(c cipher.Block, input block) (out block) {
	c.Decrypt(out[:], input[:])
	return out
}

func double(input block) (result block) {
	var carry byte
	for i := len(input) - 1; i >= 0; i-- {
		value := input[i]
		result[i] = value<<1 | carry
		carry = value >> 7
	}
	result[15] ^= 0x87 & (0 - carry)
	return result
}

func cmac(c cipher.Block, input []byte) block {
	k1 := double(encrypt(c, block{}))
	state := block{}
	for len(input) > 16 {
		state = encrypt(c, xor(state, block(input[:16])))
		input = input[16:]
	}
	var last block
	copy(last[:], input)
	subkey := k1
	if len(input) != 16 {
		last[len(input)] = 0x80
		subkey = double(k1)
	}
	return encrypt(c, xor(state, xor(last, subkey)))
}

func ctr(c cipher.Block, iv, input []byte) ([]byte, error) {
	if len(input) != 0 {
		_, carry := bits.Add64(binary.BigEndian.Uint64(iv[8:]), uint64((len(input)-1)/16), 0)
		if _, overflow := bits.Add64(binary.BigEndian.Uint64(iv), 0, carry); overflow != 0 {
			return nil, ErrInvalidInput
		}
	}
	out := make([]byte, len(input))
	cipher.NewCTR(c, iv).XORKeyStream(out, input)
	return out, nil
}

func syntheticIV(c cipher.Block, context, input []byte) block {
	var zero block
	prefix := xor(double(cmac(c, zero[:])), cmac(c, context))
	if len(input) < 16 {
		var padded block
		copy(padded[:], input)
		padded[len(input)] = 0x80
		last := xor(padded, double(prefix))
		return cmac(c, last[:])
	}
	final := append([]byte(nil), input...)
	tail := final[len(final)-16:]
	subtle.XORBytes(tail, tail, prefix[:])
	tag := cmac(c, final)
	clear(final)
	return tag
}

func sivCounter(iv block) block {
	iv[8] &= 0x7f
	iv[12] &= 0x7f
	return iv
}

func siv(mac, cipher cipher.Block, context, input []byte, opening bool) ([]byte, error) {
	if opening {
		tag := block(input[:16])
		iv := sivCounter(tag)
		plain, err := ctr(cipher, iv[:], input[16:])
		if err != nil {
			return nil, err
		}
		want := syntheticIV(mac, context, plain)
		if subtle.ConstantTimeCompare(want[:], tag[:]) != 1 {
			clear(plain)
			return nil, ErrAuthentication
		}
		return plain, nil
	}
	tag := syntheticIV(mac, context, input)
	iv := sivCounter(tag)
	ciphertext, err := ctr(cipher, iv[:], input)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16+len(ciphertext))
	copy(out, tag[:])
	copy(out[16:], ciphertext)
	return out, nil
}

var wrapIV = [8]byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}
var paddedIV = [4]byte{0xa6, 0x59, 0x59, 0xa6}

func wrapRounds(c cipher.Block, a [8]byte, input []byte) []byte {
	result := make([]byte, 8+len(input))
	body := result[8:]
	copy(body, input)
	count := len(body) / 8
	var work block
	for round := 0; round < 6; round++ {
		for index := 0; index < count; index++ {
			part := body[8*index : 8*(index+1)]
			copy(work[:8], a[:])
			copy(work[8:], part)
			c.Encrypt(work[:], work[:])
			binary.BigEndian.PutUint64(a[:], binary.BigEndian.Uint64(work[:8])^uint64(round*count+index+1))
			copy(part, work[8:])
		}
	}
	copy(result, a[:])
	return result
}

func unwrapRounds(c cipher.Block, input []byte) ([8]byte, []byte) {
	a := [8]byte(input[:8])
	result := append([]byte(nil), input[8:]...)
	count := len(result) / 8
	var work block
	for round := 5; round >= 0; round-- {
		for index := count - 1; index >= 0; index-- {
			part := result[8*index : 8*(index+1)]
			binary.BigEndian.PutUint64(work[:8], binary.BigEndian.Uint64(a[:])^uint64(round*count+index+1))
			copy(work[8:], part)
			c.Decrypt(work[:], work[:])
			copy(a[:], work[:8])
			copy(part, work[8:])
		}
	}
	clear(work[:])
	return a, result
}

func wrap(c cipher.Block, input []byte, padded, opening bool) ([]byte, error) {
	if !opening {
		if !padded {
			return wrapRounds(c, wrapIV, input), nil
		}
		var iv [8]byte
		copy(iv[:4], paddedIV[:])
		binary.BigEndian.PutUint32(iv[4:], uint32(len(input)))
		plain := make([]byte, (len(input)+7)/8*8)
		copy(plain, input)
		defer clear(plain)
		if len(plain) == 8 {
			var work block
			copy(work[:8], iv[:])
			copy(work[8:], plain)
			result := encrypt(c, work)
			clear(work[:])
			return result[:], nil
		}
		return wrapRounds(c, iv, plain), nil
	}
	var integrity [8]byte
	var out []byte
	if padded && len(input) == 16 {
		result := decrypt(c, block(input))
		integrity = [8]byte(result[:8])
		out = append([]byte(nil), result[8:]...)
		clear(result[:])
	} else {
		integrity, out = unwrapRounds(c, input)
	}
	if !padded {
		if subtle.ConstantTimeCompare(integrity[:], wrapIV[:]) == 1 {
			return out, nil
		}
	} else {
		n := uint64(binary.BigEndian.Uint32(integrity[4:]))
		size := uint64(len(out))
		// Both operands are at most 32 bits, so the top bit in the 64-bit
		// difference is the borrow. Check the entire possible padding tail.
		validLength := int((1 - ((size - n) >> 63)) & ((size - 8 - n) >> 63))
		padding := byte(0)
		for i := size - 7; i < size; i++ {
			padding |= out[i] & byte(0-(1-((i-n)>>63)))
		}
		if subtle.ConstantTimeCompare(integrity[:4], paddedIV[:]) & validLength &
			subtle.ConstantTimeByteEq(padding, 0) == 1 {
			return out[:n:n], nil
		}
	}
	clear(out)
	return nil, ErrAuthentication
}

func advanceTweak(tweak block) block {
	var carry byte
	for i, value := range tweak {
		tweak[i] = value<<1 | carry
		carry = value >> 7
	}
	tweak[0] ^= 0x87 & (0 - carry)
	return tweak
}

func xtsBlock(c cipher.Block, input, tweak block, opening bool) block {
	work := xor(input, tweak)
	if opening {
		c.Decrypt(work[:], work[:])
	} else {
		c.Encrypt(work[:], work[:])
	}
	return xor(work, tweak)
}

func xts(c, tw cipher.Block, context, input []byte, opening bool) []byte {
	tweak := encrypt(tw, block(context))
	remaining := len(input) % 16
	end := len(input)
	if remaining != 0 {
		end -= remaining + 16
	}
	out := make([]byte, len(input))
	for pos := 0; pos < end; pos += 16 {
		transformed := xtsBlock(c, block(input[pos:pos+16]), tweak, opening)
		copy(out[pos:], transformed[:])
		tweak = advanceTweak(tweak)
	}
	if remaining != 0 {
		next := advanceTweak(tweak)
		first, last := tweak, next
		if opening {
			first, last = next, tweak
		}
		intermediate := xtsBlock(c, block(input[end:end+16]), first, opening)
		stolen := intermediate
		copy(stolen[:], input[end+16:])
		transformed := xtsBlock(c, stolen, last, opening)
		copy(out[end:], transformed[:])
		copy(out[end+16:], intermediate[:remaining])
	}
	return out
}

func transform(id int, key, context, input []byte, opening bool) ([]byte, error) {
	if id < 1 || id > 20 || len(context) > maxInput {
		return nil, ErrInvalidInput
	}
	overhead := 0
	if opening {
		switch {
		case id >= 10 && id <= 12:
			overhead = 16
		case id >= 13 && id <= 15:
			overhead = 8
		case id >= 16 && id <= 18:
			overhead = 15
		}
	}
	if len(input) > maxInput+overhead {
		return nil, ErrInvalidInput
	}
	split := (id >= 10 && id <= 12) || id >= 19
	keySize := 16 + (id-1)%3*8
	if id == 20 {
		keySize = 32
	}
	expected := keySize
	if split {
		expected *= 2
	}
	if len(key) != expected {
		return nil, ErrInvalidInput
	}
	n := len(input)
	var valid bool
	switch {
	case id <= 3:
		valid = len(context) == 16 && n != 0 && n%16 == 0
	case id <= 6:
		valid = len(context) == 16
	case id <= 9:
		valid = len(context) == 0 && !opening
	case id <= 12:
		valid = !opening || n >= 16
	case id <= 15:
		valid = len(context) == 0 && n%8 == 0 && (opening && n >= 24 || !opening && n >= 16)
	case id <= 18:
		valid = len(context) == 0 && (opening && n >= 16 && n%8 == 0 || !opening && n != 0)
	default:
		valid = len(context) == 16 && n >= 16 && n <= 1<<24 &&
			subtle.ConstantTimeCompare(key[:keySize], key[keySize:]) == 0
	}
	if !valid {
		return nil, ErrInvalidInput
	}
	first, err := aes.NewCipher(key[:keySize])
	if err != nil {
		return nil, err
	}
	var second cipher.Block
	if split {
		second, err = aes.NewCipher(key[keySize:])
		if err != nil {
			return nil, err
		}
	}
	switch {
	case id <= 3:
		out := make([]byte, n)
		if opening {
			cipher.NewCBCDecrypter(first, context).CryptBlocks(out, input)
		} else {
			cipher.NewCBCEncrypter(first, context).CryptBlocks(out, input)
		}
		return out, nil
	case id <= 6:
		return ctr(first, context, input)
	case id <= 9:
		tag := cmac(first, input)
		return tag[:], nil
	case id <= 12:
		return siv(first, second, context, input, opening)
	case id <= 18:
		return wrap(first, input, id >= 16, opening)
	default:
		return xts(first, second, context, input, opening), nil
	}
}

// Seal applies the encryption, key wrapping or tagging profile.
func Seal(id int, key, context, input []byte) ([]byte, error) {
	return transform(id, key, context, input, false)
}

// Open decrypts or unwraps the selected profile.
func Open(id int, key, context, input []byte) ([]byte, error) {
	return transform(id, key, context, input, true)
}
