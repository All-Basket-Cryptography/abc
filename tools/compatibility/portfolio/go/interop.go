package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	keccak256 "github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-256/impl/go"
	ripemd160 "github.com/All-Basket-Cryptography/abc/src/crypto/hash/ripemd160/impl/go"
	sha1 "github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha1/impl/go"
	sm3 "github.com/All-Basket-Cryptography/abc/src/crypto/hash/sm3/impl/go"
	hkdfsha3256 "github.com/All-Basket-Cryptography/abc/src/crypto/kdf/hkdf-sha3-256/impl/go"
	hkdfsha3512 "github.com/All-Basket-Cryptography/abc/src/crypto/kdf/hkdf-sha3-512/impl/go"
	hkdfsm3 "github.com/All-Basket-Cryptography/abc/src/crypto/kdf/hkdf-sm3/impl/go"
	pbkdf2hmacsha1 "github.com/All-Basket-Cryptography/abc/src/crypto/kdf/pbkdf2-hmac-sha1/impl/go"
	hmacripemd160 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-ripemd160/impl/go"
	hmacsha1 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha1/impl/go"
	hmacsha224 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha224/impl/go"
	hmacsha3224 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha3-224/impl/go"
	hmacsha3384 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha3-384/impl/go"
	hmacsha512224 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha512-224/impl/go"
	hmacsha512256 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha512-256/impl/go"
	hmacsm3 "github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sm3/impl/go"
	hotpsha1 "github.com/All-Basket-Cryptography/abc/src/crypto/otp/hotp-sha1/impl/go"
	totpsha1 "github.com/All-Basket-Cryptography/abc/src/crypto/otp/totp-sha1/impl/go"
	totpsha256 "github.com/All-Basket-Cryptography/abc/src/crypto/otp/totp-sha256/impl/go"
	totpsha512 "github.com/All-Basket-Cryptography/abc/src/crypto/otp/totp-sha512/impl/go"
)

var profiles = [...]string{"sha1", "sm3", "ripemd160", "keccak-256", "hmac-sha1", "hmac-sm3", "hmac-ripemd160", "hmac-sha224", "hmac-sha512-224", "hmac-sha512-256", "hmac-sha3-224", "hmac-sha3-384", "hotp-sha1", "totp-sha1", "totp-sha256", "totp-sha512", "pbkdf2-hmac-sha1", "hkdf-sha3-256", "hkdf-sha3-512", "hkdf-sm3"}

func run(id int, key, input, context []byte, factor uint64, size int) ([]byte, error) {
	if id == 17 && factor > 1<<32-1 {
		return nil, fmt.Errorf("iteration count does not fit")
	}
	switch id {
	case 1:
		return sha1.Digest(input)
	case 2:
		return sm3.Digest(input)
	case 3:
		return ripemd160.Digest(input)
	case 4:
		return keccak256.Digest(input)
	case 5:
		return hmacsha1.Authenticate(key, input)
	case 6:
		return hmacsm3.Authenticate(key, input)
	case 7:
		return hmacripemd160.Authenticate(key, input)
	case 8:
		return hmacsha224.Authenticate(key, input)
	case 9:
		return hmacsha512224.Authenticate(key, input)
	case 10:
		return hmacsha512256.Authenticate(key, input)
	case 11:
		return hmacsha3224.Authenticate(key, input)
	case 12:
		return hmacsha3384.Authenticate(key, input)
	case 13:
		return hotpsha1.Generate(key, factor, size)
	case 14:
		return totpsha1.Generate(key, factor, size)
	case 15:
		return totpsha256.Generate(key, factor, size)
	case 16:
		return totpsha512.Generate(key, factor, size)
	case 17:
		return pbkdf2hmacsha1.Derive(key, input, uint32(factor), size)
	case 18:
		return hkdfsha3256.Derive(key, input, context, size)
	case 19:
		return hkdfsha3512.Derive(key, input, context, size)
	case 20:
		return hkdfsm3.Derive(key, input, context, size)
	default:
		return nil, fmt.Errorf("unknown profile %d", id)
	}
}

func fromHex(value string) []byte {
	result, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return result
}

func require(ok bool, profile string) {
	if !ok {
		panic(profile)
	}
}

func check(path string) {
	vectors, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer vectors.Close()
	scanner := bufio.NewScanner(vectors)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	count := 0
	var coverage [20]int
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		require(len(fields) == 7, "invalid fixture row")
		id, idErr := strconv.Atoi(fields[0])
		factor, factorErr := strconv.ParseUint(fields[4], 10, 64)
		size, sizeErr := strconv.Atoi(fields[5])
		require(idErr == nil && factorErr == nil && sizeErr == nil && id > 0 && id <= len(profiles), "invalid fixture number")
		out, err := run(id, fromHex(fields[1]), fromHex(fields[2]), fromHex(fields[3]), factor, size)
		require(err == nil && bytes.Equal(out, fromHex(fields[6])), profiles[id-1])
		coverage[id-1]++
		count++
	}
	if scanner.Err() != nil {
		panic(scanner.Err())
	}
	for id, tested := range coverage {
		require(tested > 0, profiles[id])
	}
	for id := 13; id <= 16; id++ {
		_, err := run(id, make([]byte, 15), nil, nil, 0, 6)
		require(err != nil, "OTP short key")
		for _, digits := range []int{5, 9} {
			_, err = run(id, make([]byte, 16), nil, nil, 0, digits)
			require(err != nil, "OTP invalid digits")
		}
		_, err = run(id, make([]byte, 16), nil, nil, ^uint64(0), 8)
		require(err == nil, "OTP unsigned maximum")
	}
	_, err = run(17, nil, nil, nil, 0, 32)
	require(err != nil, "PBKDF2 zero iterations")
	_, err = run(17, nil, nil, nil, 1, 0)
	require(err != nil, "PBKDF2 empty output")
	for id, width := range map[int]int{18: 32, 19: 64, 20: 32} {
		_, err = run(id, nil, nil, nil, 0, 255*width)
		require(err == nil, "HKDF maximum output")
		_, err = run(id, nil, nil, nil, 0, 255*width+1)
		require(err != nil, "HKDF oversized output")
	}
	fmt.Printf("Go: %d vectors across 20 public profiles\n", count)
}

func bench() {
	fmt.Println("profile,workload_size,repetitions,elapsed_ns")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	context := []byte("ABC interop benchmark")
	for index, profile := range profiles {
		id := index + 1
		sizes := []int{16, 256, 4096}
		if id > 16 {
			sizes = []int{16, 32, 64}
		} else if id > 12 {
			sizes = []int{6, 7, 8}
		}
		for _, size := range sizes {
			input := bytes.Repeat([]byte{0x53}, 16)
			factor, length, reps := uint64(0), size, 512
			switch {
			case id <= 12:
				input = make([]byte, size)
				for i := range input {
					input[i] = byte(i)
				}
				length = 0
			case id <= 16:
				factor = 59
			case id == 17:
				factor, reps = 1000, 16
			}
			for i := 0; i < 8; i++ {
				_, err := run(id, key, input, context, factor, length)
				require(err == nil, profile)
			}
			for {
				start := time.Now()
				for i := 0; i < reps; i++ {
					_, err := run(id, key, input, context, factor, length)
					require(err == nil, profile)
				}
				elapsed := time.Since(start)
				if elapsed >= 20*time.Millisecond {
					fmt.Printf("%s,%d,%d,%d\n", profile, size, reps, elapsed.Nanoseconds())
					break
				}
				reps *= 2
			}
		}
	}
}

func main() {
	require(len(os.Args) == 2, "pass a vector file or --bench")
	if os.Args[1] == "--bench" {
		bench()
	} else {
		check(os.Args[1])
	}
}
