package portfolio

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes128-gcm/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/blake2s/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha224/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha3-224/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha3-384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha3-512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha512-224/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/sha512-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/shake128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/hkdf-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/hkdf-sha512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/pbkdf2-hmac-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/pbkdf2-hmac-sha512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha3-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha3-512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/hmac-sha512/impl/go"
)

func TestVectors(t *testing.T) {
	path := os.Getenv("ABC_EXTENDED_FIXTURE")
	if path == "" {
		_, source, _, _ := runtime.Caller(0)
		path = filepath.Join(filepath.Dir(source), "../../../../src/internal/providers/extended/vectors.txt")
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	filter := os.Getenv("ABC_EXTENDED_PROFILE")
	profiles := make(map[string]int)
	scan := bufio.NewScanner(file)
	scan.Buffer(make([]byte, 4096), 8<<20)
	for line := 1; scan.Scan(); line++ {
		record := scan.Text()
		if record == "" || strings.HasPrefix(record, "#") {
			continue
		}
		fields := strings.Split(record, "|")
		if len(fields) != 11 {
			t.Fatalf("line %d: expected 11 fields", line)
		}
		if filter != "" && fields[0] != filter {
			continue
		}
		profile, operation := fields[0], fields[1]
		decode := func(field int) []byte {
			out, err := hex.DecodeString(fields[field])
			if err != nil {
				t.Fatalf("line %d: field %d: %v", line, field, err)
			}
			return out
		}
		number := func(field int) int {
			if fields[field] == "" {
				return 0
			}
			out, err := strconv.Atoi(fields[field])
			if err != nil || out < 0 {
				t.Fatalf("line %d: invalid integer field %d", line, field)
			}
			return out
		}
		key, input, salt, info, nonce, aad := decode(2), decode(3), decode(4), decode(5), decode(6), decode(7)
		var result []byte
		var err error
		switch profile + "/" + operation {
		case "sha224/hash":
			result, err = sha224.Digest(input)
		case "sha384/hash":
			result, err = sha384.Digest(input)
		case "sha512-224/hash":
			result, err = sha512224.Digest(input)
		case "sha512-256/hash":
			result, err = sha512256.Digest(input)
		case "sha3-224/hash":
			result, err = sha3224.Digest(input)
		case "sha3-384/hash":
			result, err = sha3384.Digest(input)
		case "sha3-512/hash":
			result, err = sha3512.Digest(input)
		case "shake128/hash":
			result, err = shake128.Digest(input, number(9))
		case "blake2s/hash":
			result, err = blake2s.Digest(input)
		case "hmac-sha384/mac":
			result, err = hmacsha384.Authenticate(key, input)
		case "hmac-sha512/mac":
			result, err = hmacsha512.Authenticate(key, input)
		case "hmac-sha3-256/mac":
			result, err = hmacsha3256.Authenticate(key, input)
		case "hmac-sha3-512/mac":
			result, err = hmacsha3512.Authenticate(key, input)
		case "hkdf-sha384/derive":
			result, err = hkdfsha384.Derive(key, salt, info, number(9))
		case "hkdf-sha512/derive":
			result, err = hkdfsha512.Derive(key, salt, info, number(9))
		case "pbkdf2-hmac-sha384/derive":
			result, err = pbkdf2hmacsha384.Derive(key, salt, number(8), number(9))
		case "pbkdf2-hmac-sha512/derive":
			result, err = pbkdf2hmacsha512.Derive(key, salt, number(8), number(9))
		case "aes128/encrypt":
			result, err = aes128.Encrypt(key, input)
		case "aes128/decrypt":
			result, err = aes128.Decrypt(key, input)
		case "aes192/encrypt":
			result, err = aes192.Encrypt(key, input)
		case "aes192/decrypt":
			result, err = aes192.Decrypt(key, input)
		case "aes128-gcm/seal":
			result, err = aes128gcm.Seal(key, nonce, aad, input)
		case "aes128-gcm/open":
			result, err = aes128gcm.Open(key, nonce, aad, input)
		default:
			t.Fatalf("line %d: unsupported operation %s/%s", line, profile, operation)
		}
		if fields[10] == "!" {
			if !errors.Is(err, aes128gcm.ErrAuthentication) || result != nil {
				t.Fatalf("line %d %s: rejection exposed output or returned %v", line, profile, err)
			}
		} else if err != nil || !bytes.Equal(result, decode(10)) {
			t.Fatalf("line %d %s %s: got %x (%v), want %s", line, profile, operation, result, err, fields[10])
		}
		profiles[fields[0]]++
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	if filter == "" && len(profiles) != 20 || filter != "" && profiles[filter] == 0 {
		t.Fatalf("unexpected fixture coverage: %d profiles", len(profiles))
	}
	for name, count := range profiles {
		t.Logf("%s: %d", name, count)
	}
}
