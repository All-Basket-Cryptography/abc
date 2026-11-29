use abc_aes_modes::Error;
use std::{env, fs, hint::black_box, time::Instant};

type Operation = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>;

struct Profile {
    id: u8,
    name: &'static str,
    key: usize,
    seal: Operation,
    open: Option<Operation>,
}

const PROFILES: [Profile; 20] = [
    Profile { id: 1, name: "aes128-cbc", key: 16, seal: abc_aes128_cbc::seal, open: Some(abc_aes128_cbc::open) },
    Profile { id: 2, name: "aes192-cbc", key: 24, seal: abc_aes192_cbc::seal, open: Some(abc_aes192_cbc::open) },
    Profile { id: 3, name: "aes256-cbc", key: 32, seal: abc_aes256_cbc::seal, open: Some(abc_aes256_cbc::open) },
    Profile { id: 4, name: "aes128-ctr", key: 16, seal: abc_aes128_ctr::seal, open: Some(abc_aes128_ctr::open) },
    Profile { id: 5, name: "aes192-ctr", key: 24, seal: abc_aes192_ctr::seal, open: Some(abc_aes192_ctr::open) },
    Profile { id: 6, name: "aes256-ctr", key: 32, seal: abc_aes256_ctr::seal, open: Some(abc_aes256_ctr::open) },
    Profile { id: 7, name: "aes128-cmac", key: 16, seal: |key, _, input| abc_aes128_cmac::authenticate(key, input), open: None },
    Profile { id: 8, name: "aes192-cmac", key: 24, seal: |key, _, input| abc_aes192_cmac::authenticate(key, input), open: None },
    Profile { id: 9, name: "aes256-cmac", key: 32, seal: |key, _, input| abc_aes256_cmac::authenticate(key, input), open: None },
    Profile { id: 10, name: "aes128-siv", key: 32, seal: abc_aes128_siv::seal, open: Some(abc_aes128_siv::open) },
    Profile { id: 11, name: "aes192-siv", key: 48, seal: abc_aes192_siv::seal, open: Some(abc_aes192_siv::open) },
    Profile { id: 12, name: "aes256-siv", key: 64, seal: abc_aes256_siv::seal, open: Some(abc_aes256_siv::open) },
    Profile { id: 13, name: "aes128-kw", key: 16, seal: abc_aes128_kw::seal, open: Some(abc_aes128_kw::open) },
    Profile { id: 14, name: "aes192-kw", key: 24, seal: abc_aes192_kw::seal, open: Some(abc_aes192_kw::open) },
    Profile { id: 15, name: "aes256-kw", key: 32, seal: abc_aes256_kw::seal, open: Some(abc_aes256_kw::open) },
    Profile { id: 16, name: "aes128-kwp", key: 16, seal: abc_aes128_kwp::seal, open: Some(abc_aes128_kwp::open) },
    Profile { id: 17, name: "aes192-kwp", key: 24, seal: abc_aes192_kwp::seal, open: Some(abc_aes192_kwp::open) },
    Profile { id: 18, name: "aes256-kwp", key: 32, seal: abc_aes256_kwp::seal, open: Some(abc_aes256_kwp::open) },
    Profile { id: 19, name: "aes128-xts", key: 32, seal: abc_aes128_xts::seal, open: Some(abc_aes128_xts::open) },
    Profile { id: 20, name: "aes256-xts", key: 64, seal: abc_aes256_xts::seal, open: Some(abc_aes256_xts::open) },
];

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn check_vectors(path: &str) {
    let corpus = fs::read_to_string(path).expect("read vectors");
    let mut coverage = [0; 20];
    for line in corpus.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let fields: Vec<_> = line.split('|').collect();
        let [id, key, context, plaintext, ciphertext] = fields.as_slice() else {
            panic!("invalid vector line");
        };
        let index: usize = id.parse::<usize>().unwrap() - 1;
        let profile = &PROFILES[index];
        coverage[index] += 1;
        let (key, context, plain, expected) = (hex(key), hex(context), hex(plaintext), hex(ciphertext));
        let actual = (profile.seal)(&key, &context, &plain).expect(profile.name);
        assert_eq!(actual, expected, "{}", profile.name);
        assert!((profile.seal)(&key[..key.len() - 1], &context, &plain).is_err());
        if let Some(open) = profile.open {
            assert_eq!(open(&key, &context, &expected).expect(profile.name), plain);
            if (10..=18).contains(&profile.id) {
                let mut damaged = expected;
                damaged[profile.id as usize % actual.len()] ^= 1;
                assert_eq!(open(&key, &context, &damaged), Err(Error::AuthenticationFailed));
                if (10..=12).contains(&profile.id) {
                    let mut wrong_context = context;
                    wrong_context.push(1);
                    assert_eq!(open(&key, &wrong_context, &actual), Err(Error::AuthenticationFailed));
                }
            }
        }
    }
    for profile in &PROFILES {
        assert!(coverage[usize::from(profile.id) - 1] > 0, "{}", profile.name);
        let key: Vec<_> = (0..profile.key as u8).collect();
        match profile.id {
            1..=3 => {
                assert!((profile.seal)(&key, &[0; 16], &[]).is_err());
                assert!((profile.seal)(&key, &[0; 16], &[0; 17]).is_err());
            }
            4..=6 => {
                assert!((profile.seal)(&key, &[255; 16], &[0; 16]).is_ok());
                assert!((profile.seal)(&key, &[255; 16], &[0; 17]).is_err());
            }
            13..=15 => assert!((profile.seal)(&key, &[], &[0; 15]).is_err()),
            16..=18 => assert!((profile.seal)(&key, &[], &[]).is_err()),
            19..=20 => {
                assert!((profile.seal)(&key, &[0; 16], &[0; 15]).is_err());
                assert!((profile.seal)(&vec![0; key.len()], &[0; 16], &[0; 16]).is_err());
            }
            _ => {}
        }
    }
    println!("Rust: {} vectors across {} public profiles", coverage.iter().sum::<usize>(), PROFILES.len());
}

fn benchmark() {
    println!("profile,payload_bytes,repetitions,elapsed_ns");
    for profile in &PROFILES {
        let key: Vec<_> = (0..profile.key as u8).collect();
        let context: &[u8] = match profile.id {
            1..=6 | 19..=20 => &[0; 16],
            10..=12 => b"ABC benchmark context",
            _ => &[],
        };
        for size in [16, 256, 4096] {
            let input: Vec<u8> = (0..size).map(|i| (i & 255) as u8).collect();
            let repetitions = if size == 4096 { 64 } else { 512 };
            let call = || black_box((profile.seal)(black_box(&key), black_box(context), black_box(&input)).unwrap());
            for _ in 0..16 {
                call();
            }
            let start = Instant::now();
            for _ in 0..repetitions {
                call();
            }
            println!("{},{size},{repetitions},{}", profile.name, start.elapsed().as_nanos());
        }
    }
}

fn main() {
    let argument = env::args().nth(1).expect("pass a vector file or --bench");
    if argument == "--bench" {
        benchmark();
    } else {
        check_vectors(&argument);
    }
}
