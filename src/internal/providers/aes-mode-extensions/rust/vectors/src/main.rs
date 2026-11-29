use std::{collections::BTreeMap, env, fs, hint::black_box, time::Instant};

use abc_aes_mode_extensions::Error;

type Transform = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>;
type Authenticate = fn(&[u8], &[u8], &[u8]) -> Result<[u8; 16], Error>;
type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

#[derive(Clone, Copy)]
enum Profile {
    Cipher(Transform, Transform),
    Gmac(Authenticate, Verify),
}

const PROFILES: [(&str, Profile); 21] = [
    (
        "aes128-cfb8",
        Profile::Cipher(abc_aes128_cfb8::seal, abc_aes128_cfb8::open),
    ),
    (
        "aes192-cfb8",
        Profile::Cipher(abc_aes192_cfb8::seal, abc_aes192_cfb8::open),
    ),
    (
        "aes256-cfb8",
        Profile::Cipher(abc_aes256_cfb8::seal, abc_aes256_cfb8::open),
    ),
    (
        "aes128-cfb128",
        Profile::Cipher(abc_aes128_cfb128::seal, abc_aes128_cfb128::open),
    ),
    (
        "aes192-cfb128",
        Profile::Cipher(abc_aes192_cfb128::seal, abc_aes192_cfb128::open),
    ),
    (
        "aes256-cfb128",
        Profile::Cipher(abc_aes256_cfb128::seal, abc_aes256_cfb128::open),
    ),
    (
        "aes128-ofb",
        Profile::Cipher(abc_aes128_ofb::seal, abc_aes128_ofb::open),
    ),
    (
        "aes192-ofb",
        Profile::Cipher(abc_aes192_ofb::seal, abc_aes192_ofb::open),
    ),
    (
        "aes256-ofb",
        Profile::Cipher(abc_aes256_ofb::seal, abc_aes256_ofb::open),
    ),
    (
        "aes128-cbc-cs1",
        Profile::Cipher(abc_aes128_cbc_cs1::seal, abc_aes128_cbc_cs1::open),
    ),
    (
        "aes192-cbc-cs1",
        Profile::Cipher(abc_aes192_cbc_cs1::seal, abc_aes192_cbc_cs1::open),
    ),
    (
        "aes256-cbc-cs1",
        Profile::Cipher(abc_aes256_cbc_cs1::seal, abc_aes256_cbc_cs1::open),
    ),
    (
        "aes128-cbc-cs2",
        Profile::Cipher(abc_aes128_cbc_cs2::seal, abc_aes128_cbc_cs2::open),
    ),
    (
        "aes192-cbc-cs2",
        Profile::Cipher(abc_aes192_cbc_cs2::seal, abc_aes192_cbc_cs2::open),
    ),
    (
        "aes256-cbc-cs2",
        Profile::Cipher(abc_aes256_cbc_cs2::seal, abc_aes256_cbc_cs2::open),
    ),
    (
        "aes128-cbc-cs3",
        Profile::Cipher(abc_aes128_cbc_cs3::seal, abc_aes128_cbc_cs3::open),
    ),
    (
        "aes192-cbc-cs3",
        Profile::Cipher(abc_aes192_cbc_cs3::seal, abc_aes192_cbc_cs3::open),
    ),
    (
        "aes256-cbc-cs3",
        Profile::Cipher(abc_aes256_cbc_cs3::seal, abc_aes256_cbc_cs3::open),
    ),
    (
        "aes128-gmac",
        Profile::Gmac(abc_aes128_gmac::authenticate, abc_aes128_gmac::verify),
    ),
    (
        "aes192-gmac",
        Profile::Gmac(abc_aes192_gmac::authenticate, abc_aes192_gmac::verify),
    ),
    (
        "aes256-gmac",
        Profile::Gmac(abc_aes256_gmac::authenticate, abc_aes256_gmac::verify),
    ),
];

struct Case {
    key: Vec<u8>,
    iv: Vec<u8>,
    input: Vec<u8>,
    expected: Option<Vec<u8>>,
}

impl Case {
    fn check(&self, profile: Profile) {
        let (key, iv, input) = (&self.key, &self.iv, &self.input);
        match (profile, &self.expected) {
            (Profile::Cipher(seal, open), Some(expected)) => {
                assert_eq!(&seal(key, iv, input).unwrap(), expected);
                assert_eq!(&open(key, iv, expected).unwrap(), input);
            }
            (Profile::Cipher(seal, open), None) => {
                assert!(seal(key, iv, input).is_err());
                assert!(open(key, iv, input).is_err());
            }
            (Profile::Gmac(authenticate, verify), Some(expected)) => {
                assert_eq!(authenticate(key, iv, input).unwrap().as_slice(), expected);
                assert!(verify(key, iv, input, expected));
                let mut changed = expected.clone();
                changed[0] ^= 1;
                assert!(!verify(key, iv, input, &changed));
                assert!(!verify(key, iv, input, &expected[..15]));
            }
            (Profile::Gmac(authenticate, verify), None) => {
                assert!(authenticate(key, iv, input).is_err());
                assert!(!verify(key, iv, input, &[0; 16]));
            }
        }
    }

    fn benchmark(&self, name: &str, profile: Profile) {
        let expected = self.expected.as_ref().unwrap();
        let (key, iv, input) = (&self.key, &self.iv, &self.input);
        match profile {
            Profile::Cipher(seal, open) => {
                measure(name, "seal", input.len(), || seal(key, iv, input).unwrap());
                measure(name, "open", input.len(), || {
                    open(key, iv, expected).unwrap()
                });
            }
            Profile::Gmac(authenticate, verify) => {
                measure(name, "authenticate", input.len(), || {
                    authenticate(key, iv, input).unwrap()
                });
                measure(name, "verify", input.len(), || {
                    verify(key, iv, input, expected)
                });
            }
        }
    }
}

fn measure<T>(profile: &str, operation: &str, size: usize, mut call: impl FnMut() -> T) {
    for _ in 0..5 {
        black_box(call());
    }
    let start = Instant::now();
    const REPEATS: usize = 100;
    for _ in 0..REPEATS {
        black_box(call());
    }
    let nanos = start.elapsed().as_nanos();
    println!("{profile},{operation},{size},{REPEATS},{nanos}");
}

fn hex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&input[index..index + 2], 16).unwrap())
        .collect()
}

fn main() {
    let mut args = env::args().skip(1);
    let corpus = fs::read_to_string(args.next().expect("pass the corpus path")).unwrap();
    let benchmark = args.next().as_deref() == Some("--bench");
    let mut fixtures = BTreeMap::new();
    let mut count = 0;
    for line in corpus
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<_> = line.split('|').collect();
        assert_eq!(fields.len(), 5);
        let id: usize = fields[0].parse().unwrap();
        let case = Case {
            key: hex(fields[1]),
            iv: hex(fields[2]),
            input: hex(fields[3]),
            expected: (fields[4] != "-").then(|| hex(fields[4])),
        };
        let (name, profile) = PROFILES[id - 1];
        if !benchmark {
            case.check(profile);
        }
        let sizes = if name.contains("-cbc-cs") {
            [17, 257, 4097]
        } else {
            [16, 256, 4096]
        };
        if case.expected.is_some() && sizes.contains(&case.input.len()) {
            fixtures.entry((id, case.input.len())).or_insert(case);
        }
        count += 1;
    }
    assert_eq!(fixtures.len(), 63);
    if benchmark {
        println!("profile,operation,workload_size,repetitions,elapsed_ns");
        for ((id, _), case) in fixtures {
            let (name, profile) = PROFILES[id - 1];
            case.benchmark(name, profile);
        }
    } else {
        println!("Rust verified {count} AES extension cases");
    }
}
