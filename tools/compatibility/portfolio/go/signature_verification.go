package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	ecdsap256sha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-p256-sha384/impl/go"
	ecdsap384sha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-p384-sha256/impl/go"
	ecdsap384sha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-p384-sha384/impl/go"
	ecdsap384sha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-p384-sha512/impl/go"
	ecdsap521sha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-p521-sha512/impl/go"
	ecdsasecp256k1sha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/ecdsa-secp256k1-sha256/impl/go"
	rsa2048pkcs1sha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pkcs1-sha256/impl/go"
	rsa2048pkcs1sha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pkcs1-sha384/impl/go"
	rsa2048pkcs1sha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pkcs1-sha512/impl/go"
	rsa2048psssha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pss-sha256/impl/go"
	rsa2048psssha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pss-sha384/impl/go"
	rsa2048psssha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa2048-pss-sha512/impl/go"
	rsa3072pkcs1sha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pkcs1-sha256/impl/go"
	rsa3072pkcs1sha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pkcs1-sha384/impl/go"
	rsa3072pkcs1sha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pkcs1-sha512/impl/go"
	rsa3072psssha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pss-sha256/impl/go"
	rsa3072psssha384 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pss-sha384/impl/go"
	rsa3072psssha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa3072-pss-sha512/impl/go"
	rsa4096pkcs1sha256 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa4096-pkcs1-sha256/impl/go"
	rsa4096psssha512 "github.com/All-Basket-Cryptography/abc/src/crypto/signature/rsa4096-pss-sha512/impl/go"
)

var profiles = [...]struct {
	name   string
	verify func([]byte, []byte, []byte) bool
}{
	{"rsa2048-pkcs1-sha256", rsa2048pkcs1sha256.Verify},
	{"rsa2048-pkcs1-sha384", rsa2048pkcs1sha384.Verify},
	{"rsa2048-pkcs1-sha512", rsa2048pkcs1sha512.Verify},
	{"rsa2048-pss-sha256", rsa2048psssha256.Verify},
	{"rsa2048-pss-sha384", rsa2048psssha384.Verify},
	{"rsa2048-pss-sha512", rsa2048psssha512.Verify},
	{"rsa3072-pkcs1-sha256", rsa3072pkcs1sha256.Verify},
	{"rsa3072-pkcs1-sha384", rsa3072pkcs1sha384.Verify},
	{"rsa3072-pkcs1-sha512", rsa3072pkcs1sha512.Verify},
	{"rsa3072-pss-sha256", rsa3072psssha256.Verify},
	{"rsa3072-pss-sha384", rsa3072psssha384.Verify},
	{"rsa3072-pss-sha512", rsa3072psssha512.Verify},
	{"rsa4096-pkcs1-sha256", rsa4096pkcs1sha256.Verify},
	{"rsa4096-pss-sha512", rsa4096psssha512.Verify},
	{"ecdsa-p384-sha256", ecdsap384sha256.Verify},
	{"ecdsa-p384-sha384", ecdsap384sha384.Verify},
	{"ecdsa-p384-sha512", ecdsap384sha512.Verify},
	{"ecdsa-p521-sha512", ecdsap521sha512.Verify},
	{"ecdsa-secp256k1-sha256", ecdsasecp256k1sha256.Verify},
	{"ecdsa-p256-sha384", ecdsap256sha384.Verify},
}

type vector struct {
	key, message, signature []byte
}

func decode(field string) []byte {
	result, err := hex.DecodeString(field)
	if err != nil {
		panic(err)
	}
	return result
}

func main() {
	if len(os.Args) < 2 {
		panic("pass the corpus path")
	}
	file, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer file.Close()

	benchmark := len(os.Args) == 3 && os.Args[2] == "--bench"
	fixtures := make(map[[2]int]vector)
	count := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 5 {
			panic("invalid corpus vector")
		}
		profile, err := strconv.Atoi(fields[0])
		if err != nil || profile < 1 || profile > len(profiles) {
			panic("invalid profile")
		}
		count++
		sample := vector{decode(fields[1]), decode(fields[2]), decode(fields[3])}
		valid := fields[4] == "1"
		if !benchmark && profiles[profile-1].verify(sample.key, sample.message, sample.signature) != valid {
			panic(fmt.Sprintf("vector %d, profile %d produced the wrong result", count, profile))
		}
		size := len(sample.message)
		if valid && (size == 16 || size == 256 || size == 4096) {
			slot := [2]int{profile, size}
			if _, exists := fixtures[slot]; !exists {
				fixtures[slot] = sample
			}
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
	if len(fixtures) != 60 {
		panic("incomplete corpus")
	}
	if !benchmark {
		fmt.Printf("Go verified %d cases\n", count)
		return
	}

	fmt.Println("profile,workload_size,repetitions,elapsed_ns")
	for index, profile := range profiles {
		for _, size := range []int{16, 256, 4096} {
			sample := fixtures[[2]int{index + 1, size}]
			check := func() {
				if !profile.verify(sample.key, sample.message, sample.signature) {
					panic("verification failed for a benchmark fixture")
				}
			}
			for range 5 {
				check()
			}
			const repetitions = 100
			start := time.Now()
			for range repetitions {
				check()
			}
			fmt.Printf("%s,%d,%d,%d\n", profile.name, size, repetitions, time.Since(start).Nanoseconds())
		}
	}
}
