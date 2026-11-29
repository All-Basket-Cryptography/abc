package extended

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestVectors(t *testing.T) {
	path := os.Getenv("ABC_EXTENDED_FIXTURE")
	if path == "" {
		path = "../vectors.txt"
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
		profile, operation := Profile(fields[0]), fields[1]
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
		switch operation {
		case "hash":
			result, err = Digest(profile, input, number(9))
		case "mac":
			result, err = Authenticate(profile, key, input)
		case "derive":
			result, err = Derive(profile, key, salt, info, number(8), number(9))
		case "encrypt", "decrypt":
			result, err = Block(profile, key, input, operation == "decrypt")
		case "seal", "open":
			if profile != AES128GCM {
				t.Fatalf("line %d: invalid AEAD profile", line)
			}
			if operation == "seal" {
				result, err = Seal(key, nonce, aad, input)
			} else {
				result, err = Open(key, nonce, aad, input)
			}
		default:
			t.Fatalf("line %d: unknown operation %s", line, operation)
		}
		if fields[10] == "!" {
			if !errors.Is(err, ErrAuthentication) || result != nil {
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
