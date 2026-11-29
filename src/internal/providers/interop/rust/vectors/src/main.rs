use abc_interop::Error;
use std::{env, fs, hint::black_box, time::Instant};

const PROFILES: [&str; 20] = ["sha1", "sm3", "ripemd160", "keccak-256", "hmac-sha1", "hmac-sm3", "hmac-ripemd160", "hmac-sha224", "hmac-sha512-224", "hmac-sha512-256", "hmac-sha3-224", "hmac-sha3-384", "hotp-sha1", "totp-sha1", "totp-sha256", "totp-sha512", "pbkdf2-hmac-sha1", "hkdf-sha3-256", "hkdf-sha3-512", "hkdf-sm3"];

fn run(id: usize, key: &[u8], input: &[u8], context: &[u8], factor: u64, size: usize) -> Result<Vec<u8>, Error> {
    match id {
        1 => abc_sha1::digest(input),
        2 => abc_sm3::digest(input),
        3 => abc_ripemd160::digest(input),
        4 => abc_keccak_256::digest(input),
        5 => abc_hmac_sha1::authenticate(key, input),
        6 => abc_hmac_sm3::authenticate(key, input),
        7 => abc_hmac_ripemd160::authenticate(key, input),
        8 => abc_hmac_sha224::authenticate(key, input),
        9 => abc_hmac_sha512_224::authenticate(key, input),
        10 => abc_hmac_sha512_256::authenticate(key, input),
        11 => abc_hmac_sha3_224::authenticate(key, input),
        12 => abc_hmac_sha3_384::authenticate(key, input),
        13 => abc_hotp_sha1::generate(key, factor, size),
        14 => abc_totp_sha1::generate(key, factor, size),
        15 => abc_totp_sha256::generate(key, factor, size),
        16 => abc_totp_sha512::generate(key, factor, size),
        17 => abc_pbkdf2_hmac_sha1::derive(key, input, factor.try_into().map_err(|_| Error::InvalidInput)?, size),
        18 => abc_hkdf_sha3_256::derive(key, input, context, size),
        19 => abc_hkdf_sha3_512::derive(key, input, context, size),
        20 => abc_hkdf_sm3::derive(key, input, context, size),
        _ => Err(Error::InvalidInput),
    }
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn check(path: &str) {
    let corpus = fs::read_to_string(path).expect("read vectors");
    let mut coverage = [0; 20];
    for line in corpus.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let fields: Vec<_> = line.split('|').collect();
        let [id, key, input, context, factor, size, expected] = fields.as_slice() else {
            panic!("invalid vector");
        };
        let id = id.parse::<usize>().unwrap();
        let test = PROFILES[id - 1];
        assert_eq!(run(id, &hex(key), &hex(input), &hex(context), factor.parse().unwrap(),
                       size.parse().unwrap()).expect(test), hex(expected), "{test}");
        coverage[id - 1] += 1;
    }
    assert!(coverage.iter().all(|&vectors| vectors > 0));
    for id in 13..=16 {
        assert!(run(id, &[0; 15], &[], &[], 0, 6).is_err());
        for digits in [5, 9] {
            assert!(run(id, &[0; 16], &[], &[], 0, digits).is_err());
        }
        assert!(run(id, &[0; 16], &[], &[], u64::MAX, 8).is_ok());
    }
    assert!(run(17, b"password", b"salt", &[], 0, 32).is_err());
    assert!(run(17, b"password", b"salt", &[], 1, 0).is_err());
    assert!(run(17, b"password", b"salt", &[], 1 << 31, 32).is_err());
    for (id, width) in [(18, 32), (19, 64), (20, 32)] {
        assert!(run(id, b"ikm", &[], &[], 0, 255 * width).is_ok());
        assert!(run(id, b"ikm", &[], &[], 0, 255 * width + 1).is_err());
    }
    println!("Rust: {} vectors across 20 public profiles", coverage.iter().sum::<usize>());
}

fn benchmark() {
    println!("profile,workload_size,repetitions,elapsed_ns");
    let key: Vec<_> = (0..32).collect();
    for (index, name) in PROFILES.iter().enumerate() {
        let id = index + 1;
        let sizes = if id <= 12 { [16, 256, 4096] } else if id <= 16 { [6, 7, 8] } else { [16, 32, 64] };
        for size in sizes {
            let input: Vec<u8> = if id <= 12 { (0..size).map(|position| position as u8).collect() } else { vec![0x53; 16] };
            let (factor, output_size) = if id <= 12 { (0, 0) } else if id <= 16 { (59, size) }
                else if id == 17 { (1000, size) } else { (0, size) };
            let repetitions = if id == 17 { 16 } else { 512 };
            let call = || black_box(run(id, black_box(&key), black_box(&input), b"ABC interop benchmark",
                                      factor, output_size).unwrap());
            for _ in 0..8 { call(); }
            let start = Instant::now();
            for _ in 0..repetitions { call(); }
            println!("{name},{size},{repetitions},{}", start.elapsed().as_nanos());
        }
    }
}

fn main() {
    let argument = env::args().nth(1).expect("pass a vector file or --bench");
    if argument == "--bench" { benchmark(); } else { check(&argument); }
}
