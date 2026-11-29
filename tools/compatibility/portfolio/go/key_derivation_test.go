package portfolio

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-ctr-hmac-sha256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-ctr-hmac-sha3-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-ctr-hmac-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-ctr-hmac-sha512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-kmac128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/kbkdf-kmac256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-hmac-sha256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-hmac-sha3-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-hmac-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-hmac-sha512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-sha256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-sha3-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/onestep-sha512/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/tls13-expand-label-sha256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/tls13-expand-label-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/x963kdf-sha256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/x963kdf-sha3-256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/x963kdf-sha384/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/kdf/x963kdf-sha512/impl/go"
)

type kdfInputs struct {
	secret, info, salt, label []byte
}

var keyDerivationProfiles = map[string]func(kdfInputs, []byte) error{
	"kbkdf-ctr-hmac-sha256":   func(v kdfInputs, output []byte) error { return kbkdfctrhmacsha256.Derive(v.secret, v.info, output) },
	"kbkdf-ctr-hmac-sha384":   func(v kdfInputs, output []byte) error { return kbkdfctrhmacsha384.Derive(v.secret, v.info, output) },
	"kbkdf-ctr-hmac-sha512":   func(v kdfInputs, output []byte) error { return kbkdfctrhmacsha512.Derive(v.secret, v.info, output) },
	"kbkdf-ctr-hmac-sha3-256": func(v kdfInputs, output []byte) error { return kbkdfctrhmacsha3256.Derive(v.secret, v.info, output) },
	"onestep-sha256":          func(v kdfInputs, output []byte) error { return onestepsha256.Derive(v.secret, v.info, output) },
	"onestep-sha384":          func(v kdfInputs, output []byte) error { return onestepsha384.Derive(v.secret, v.info, output) },
	"onestep-sha512":          func(v kdfInputs, output []byte) error { return onestepsha512.Derive(v.secret, v.info, output) },
	"onestep-sha3-256":        func(v kdfInputs, output []byte) error { return onestepsha3256.Derive(v.secret, v.info, output) },
	"onestep-hmac-sha256": func(v kdfInputs, output []byte) error {
		return onestephmacsha256.Derive(v.secret, v.info, v.salt, output)
	},
	"onestep-hmac-sha384": func(v kdfInputs, output []byte) error {
		return onestephmacsha384.Derive(v.secret, v.info, v.salt, output)
	},
	"onestep-hmac-sha512": func(v kdfInputs, output []byte) error {
		return onestephmacsha512.Derive(v.secret, v.info, v.salt, output)
	},
	"onestep-hmac-sha3-256": func(v kdfInputs, output []byte) error {
		return onestephmacsha3256.Derive(v.secret, v.info, v.salt, output)
	},
	"x963kdf-sha256":   func(v kdfInputs, output []byte) error { return x963kdfsha256.Derive(v.secret, v.info, output) },
	"x963kdf-sha384":   func(v kdfInputs, output []byte) error { return x963kdfsha384.Derive(v.secret, v.info, output) },
	"x963kdf-sha512":   func(v kdfInputs, output []byte) error { return x963kdfsha512.Derive(v.secret, v.info, output) },
	"x963kdf-sha3-256": func(v kdfInputs, output []byte) error { return x963kdfsha3256.Derive(v.secret, v.info, output) },
	"tls13-expand-label-sha256": func(v kdfInputs, output []byte) error {
		return tls13expandlabelsha256.Derive(v.secret, v.label, v.info, output)
	},
	"tls13-expand-label-sha384": func(v kdfInputs, output []byte) error {
		return tls13expandlabelsha384.Derive(v.secret, v.label, v.info, output)
	},
	"kbkdf-kmac128": func(v kdfInputs, output []byte) error { return kbkdfkmac128.Derive(v.secret, v.label, v.info, output) },
	"kbkdf-kmac256": func(v kdfInputs, output []byte) error { return kbkdfkmac256.Derive(v.secret, v.label, v.info, output) },
}

func TestKeyDerivationProfiles(t *testing.T) {
	fixture := os.Getenv("ABC_KEY_DERIVATION_FIXTURE")
	if fixture == "" {
		fixture = "../../../../src/internal/providers/key-derivation/vectors.txt"
	}
	file, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	rows := bufio.NewScanner(file)
	rows.Buffer(make([]byte, 4096), 8<<20)
	count := 0
	for line := 1; rows.Scan(); line++ {
		row := rows.Text()
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		fields := strings.Split(row, "|")
		if len(fields) != 7 {
			t.Fatalf("line %d: expected seven fields", line)
		}
		run := keyDerivationProfiles[fields[0]]
		if run == nil {
			t.Fatalf("line %d: unknown profile %q", line, fields[0])
		}
		decode := func(data string) []byte {
			result, err := hex.DecodeString(data)
			if err != nil {
				t.Fatalf("line %d: %v", line, err)
			}
			return result
		}
		size, err := strconv.ParseUint(fields[5], 10, 31)
		if err != nil {
			t.Fatalf("line %d: %v", line, err)
		}
		input := kdfInputs{decode(fields[1]), decode(fields[2]), decode(fields[3]), decode(fields[4])}
		output := bytes.Repeat([]byte{0xa5}, int(size))
		err = run(input, output)
		if fields[6] == "!" {
			if err == nil || !bytes.Equal(output, bytes.Repeat([]byte{0xa5}, len(output))) {
				t.Fatalf("line %d %s: expected rejection with unchanged output", line, fields[0])
			}
		} else if err != nil || !bytes.Equal(output, decode(fields[6])) {
			t.Fatalf("line %d %s: got %x (%v), want %s", line, fields[0], output, err, fields[6])
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("fixture has no vectors")
	}
	t.Logf("passed %d vectors", count)
}

var benchmarkDerivedByte byte

func BenchmarkKeyDerivationProfiles(b *testing.B) {
	profiles := make([]string, 0, len(keyDerivationProfiles))
	for profile := range keyDerivationProfiles {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	for _, profile := range profiles {
		run := keyDerivationProfiles[profile]
		var key [48]byte
		for i := range key {
			key[i] = byte(i)
		}
		secret := key[:32]
		if profile == "tls13-expand-label-sha384" {
			secret = key[:]
		}
		input := kdfInputs{secret, []byte("ABC benchmark context"), bytes.Repeat([]byte{0xa5}, 32), []byte("ABC benchmark")}
		for _, size := range []int{32, 64, 1024} {
			b.Run(fmt.Sprintf("%s/%d", profile, size), func(b *testing.B) {
				output := make([]byte, size)
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					if err := run(input, output); err != nil {
						b.Fatal(err)
					}
				}
				benchmarkDerivedByte = output[0]
			})
		}
	}
}
