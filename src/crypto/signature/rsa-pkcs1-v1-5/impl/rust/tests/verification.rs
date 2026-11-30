use abc_rsa_pkcs1_v1_5::{verify, Hash};

const MESSAGE: &[u8] = b"ABC protocol RSA verification fixture";
const EXPONENT: &[u8] = &[1, 0, 1];

fn hex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn verifies_sha2_at_both_limits_and_with_a_non_octet_modulus() {
    for line in include_str!("openssl-vectors.txt").lines() {
        let mut fields = line.split('|');
        let bits = fields.next().unwrap().parse::<usize>().unwrap();
        let modulus = hex(fields.next().unwrap());
        assert_eq!(
            modulus.len() * 8 - modulus[0].leading_zeros() as usize,
            bits
        );
        for hash in [Hash::Sha256, Hash::Sha384, Hash::Sha512] {
            let signature = hex(fields.next().unwrap());
            assert!(
                verify(&modulus, EXPONENT, hash, MESSAGE, &signature),
                "{bits}, {hash:?}"
            );
            assert!(!verify(&modulus, EXPONENT, hash, b"changed", &signature));
            assert!(!verify(&modulus, &[3], hash, MESSAGE, &signature));
            let wrong_hash = if hash == Hash::Sha256 {
                Hash::Sha384
            } else {
                Hash::Sha256
            };
            assert!(!verify(&modulus, EXPONENT, wrong_hash, MESSAGE, &signature));

            let mut padded = vec![0];
            padded.extend_from_slice(&modulus);
            assert!(!verify(&padded, EXPONENT, hash, MESSAGE, &signature));
            assert!(!verify(&modulus, EXPONENT, hash, MESSAGE, &signature[1..]));
        }
    }
}
