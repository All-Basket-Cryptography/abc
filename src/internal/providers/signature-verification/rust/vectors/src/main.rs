use std::{collections::BTreeMap, env, fs, hint::black_box, time::Instant};

type Verify = fn(&[u8], &[u8], &[u8]) -> bool;
const PROFILES: [(&str, Verify); 20] = [
    ("rsa2048-pkcs1-sha256", abc_rsa2048_pkcs1_sha256::verify),
    ("rsa2048-pkcs1-sha384", abc_rsa2048_pkcs1_sha384::verify),
    ("rsa2048-pkcs1-sha512", abc_rsa2048_pkcs1_sha512::verify),
    ("rsa2048-pss-sha256", abc_rsa2048_pss_sha256::verify),
    ("rsa2048-pss-sha384", abc_rsa2048_pss_sha384::verify),
    ("rsa2048-pss-sha512", abc_rsa2048_pss_sha512::verify),
    ("rsa3072-pkcs1-sha256", abc_rsa3072_pkcs1_sha256::verify),
    ("rsa3072-pkcs1-sha384", abc_rsa3072_pkcs1_sha384::verify),
    ("rsa3072-pkcs1-sha512", abc_rsa3072_pkcs1_sha512::verify),
    ("rsa3072-pss-sha256", abc_rsa3072_pss_sha256::verify),
    ("rsa3072-pss-sha384", abc_rsa3072_pss_sha384::verify),
    ("rsa3072-pss-sha512", abc_rsa3072_pss_sha512::verify),
    ("rsa4096-pkcs1-sha256", abc_rsa4096_pkcs1_sha256::verify),
    ("rsa4096-pss-sha512", abc_rsa4096_pss_sha512::verify),
    ("ecdsa-p384-sha256", abc_ecdsa_p384_sha256::verify),
    ("ecdsa-p384-sha384", abc_ecdsa_p384_sha384::verify),
    ("ecdsa-p384-sha512", abc_ecdsa_p384_sha512::verify),
    ("ecdsa-p521-sha512", abc_ecdsa_p521_sha512::verify),
    ("ecdsa-secp256k1-sha256", abc_ecdsa_secp256k1_sha256::verify),
    ("ecdsa-p256-sha384", abc_ecdsa_p256_sha384::verify),
];

struct Case {
    profile: usize,
    key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    valid: bool,
}

impl Case {
    fn verify(&self) -> bool {
        PROFILES[self.profile - 1].1(&self.key, &self.message, &self.signature)
    }
}

fn hex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0);
    (0..input.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&input[index..index + 2], 16).unwrap())
        .collect()
}

fn main() {
    let mut args = env::args().skip(1);
    let input = fs::read_to_string(args.next().expect("pass the corpus path")).unwrap();
    let benchmark = args.next().as_deref() == Some("--bench");
    let mut fixtures = BTreeMap::new();
    let mut count = 0;
    for line in input.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split('|').collect();
        assert_eq!(fields.len(), 5);
        count += 1;
        let case = Case {
            profile: fields[0].parse().unwrap(),
            key: hex(fields[1]),
            message: hex(fields[2]),
            signature: hex(fields[3]),
            valid: fields[4] == "1",
        };
        if !benchmark {
            assert_eq!(
                case.verify(),
                case.valid,
                "vector {count}, profile {}",
                case.profile
            );
        }
        if case.valid && [16, 256, 4096].contains(&case.message.len()) {
            fixtures
                .entry((case.profile, case.message.len()))
                .or_insert(case);
        }
    }
    assert_eq!(fixtures.len(), 60);
    if !benchmark {
        println!("Rust verified {count} cases");
        return;
    }
    println!("profile,workload_size,repetitions,elapsed_ns");
    for ((profile, size), case) in fixtures {
        for _ in 0..5 {
            assert!(black_box(case.verify()));
        }
        let repeats = 100;
        let start = Instant::now();
        for _ in 0..repeats {
            assert!(black_box(black_box(&case).verify()));
        }
        let elapsed = start.elapsed().as_nanos();
        println!("{},{size},{repeats},{elapsed}", PROFILES[profile - 1].0);
    }
}
