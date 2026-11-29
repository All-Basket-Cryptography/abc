use abc_kbkdf_ctr_hmac_sha256::Error;
use std::{
    env, fs,
    hint::black_box,
    time::{Duration, Instant},
};

struct Inputs<'a> {
    secret: &'a [u8],
    info: &'a [u8],
    salt: &'a [u8],
    label: &'a [u8],
}

type Operation = fn(&Inputs<'_>, &mut [u8]) -> Result<(), Error>;
type RunResult<T> = Result<T, Box<dyn std::error::Error>>;

const PROFILES: &[(&str, Operation)] = &[
    ("kbkdf-ctr-hmac-sha256", |v, output| {
        abc_kbkdf_ctr_hmac_sha256::derive(v.secret, v.info, output)
    }),
    ("kbkdf-ctr-hmac-sha384", |v, output| {
        abc_kbkdf_ctr_hmac_sha384::derive(v.secret, v.info, output)
    }),
    ("kbkdf-ctr-hmac-sha512", |v, output| {
        abc_kbkdf_ctr_hmac_sha512::derive(v.secret, v.info, output)
    }),
    ("kbkdf-ctr-hmac-sha3-256", |v, output| {
        abc_kbkdf_ctr_hmac_sha3_256::derive(v.secret, v.info, output)
    }),
    ("onestep-sha256", |v, output| {
        abc_onestep_sha256::derive(v.secret, v.info, output)
    }),
    ("onestep-sha384", |v, output| {
        abc_onestep_sha384::derive(v.secret, v.info, output)
    }),
    ("onestep-sha512", |v, output| {
        abc_onestep_sha512::derive(v.secret, v.info, output)
    }),
    ("onestep-sha3-256", |v, output| {
        abc_onestep_sha3_256::derive(v.secret, v.info, output)
    }),
    ("onestep-hmac-sha256", |v, output| {
        abc_onestep_hmac_sha256::derive(v.secret, v.info, v.salt, output)
    }),
    ("onestep-hmac-sha384", |v, output| {
        abc_onestep_hmac_sha384::derive(v.secret, v.info, v.salt, output)
    }),
    ("onestep-hmac-sha512", |v, output| {
        abc_onestep_hmac_sha512::derive(v.secret, v.info, v.salt, output)
    }),
    ("onestep-hmac-sha3-256", |v, output| {
        abc_onestep_hmac_sha3_256::derive(v.secret, v.info, v.salt, output)
    }),
    ("x963kdf-sha256", |v, output| {
        abc_x963kdf_sha256::derive(v.secret, v.info, output)
    }),
    ("x963kdf-sha384", |v, output| {
        abc_x963kdf_sha384::derive(v.secret, v.info, output)
    }),
    ("x963kdf-sha512", |v, output| {
        abc_x963kdf_sha512::derive(v.secret, v.info, output)
    }),
    ("x963kdf-sha3-256", |v, output| {
        abc_x963kdf_sha3_256::derive(v.secret, v.info, output)
    }),
    ("tls13-expand-label-sha256", |v, output| {
        abc_tls13_expand_label_sha256::derive(v.secret, v.label, v.info, output)
    }),
    ("tls13-expand-label-sha384", |v, output| {
        abc_tls13_expand_label_sha384::derive(v.secret, v.label, v.info, output)
    }),
    ("kbkdf-kmac128", |v, output| {
        abc_kbkdf_kmac128::derive(v.secret, v.label, v.info, output)
    }),
    ("kbkdf-kmac256", |v, output| {
        abc_kbkdf_kmac256::derive(v.secret, v.label, v.info, output)
    }),
];

fn decode(input: &str) -> RunResult<Vec<u8>> {
    if !input.is_ascii() || !input.len().is_multiple_of(2) {
        return Err("invalid hexadecimal field".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).map_err(Into::into))
        .collect()
}

fn row(line: &str) -> RunResult<()> {
    let fields = line.split('|').collect::<Vec<_>>();
    let [profile, secret, info, salt, label, size, expected] = fields.as_slice() else {
        return Err("expected seven fields".into());
    };
    let (_, derive) = PROFILES
        .iter()
        .find(|(id, _)| id == profile)
        .ok_or("unknown profile")?;
    let (secret, info, salt, label) = (
        decode(secret)?,
        decode(info)?,
        decode(salt)?,
        decode(label)?,
    );
    let input = Inputs {
        secret: &secret,
        info: &info,
        salt: &salt,
        label: &label,
    };
    let mut output = vec![0xa5; size.parse()?];
    let result = derive(&input, &mut output);
    if *expected == "!" {
        if result.is_ok() || !output.iter().all(|&byte| byte == 0xa5) {
            return Err("expected rejection with unchanged output".into());
        }
    } else {
        result?;
        if output != decode(expected)? {
            return Err("output differs from the known answer".into());
        }
    }
    Ok(())
}

fn vectors(path: &std::ffi::OsStr) -> RunResult<()> {
    let fixture = fs::read_to_string(path)?;
    let mut count = 0;
    for (index, line) in fixture.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        row(line).map_err(|error| format!("line {}: {error}", index + 1))?;
        count += 1;
    }
    if count == 0 {
        return Err("fixture has no vectors".into());
    }
    println!("passed {count} vectors");
    Ok(())
}

fn benchmark() -> RunResult<()> {
    let key = std::array::from_fn::<u8, 48, _>(|i| i as u8);
    println!("profile,size,repetitions,elapsed_ns");
    for &(profile, derive) in PROFILES {
        let secret: &[u8] = if profile == "tls13-expand-label-sha384" {
            &key
        } else {
            &key[..32]
        };
        let input = Inputs {
            secret,
            info: b"ABC benchmark context",
            salt: &[0xa5; 32],
            label: b"ABC benchmark",
        };
        for size in [32, 64, 1024] {
            let mut output = vec![0; size];
            let mut repetitions = 1;
            loop {
                let start = Instant::now();
                for _ in 0..repetitions {
                    derive(black_box(&input), black_box(&mut output))?;
                }
                let elapsed = start.elapsed();
                if elapsed >= Duration::from_millis(25) {
                    println!("{profile},{size},{repetitions},{}", elapsed.as_nanos());
                    break;
                }
                repetitions *= 2;
            }
        }
    }
    Ok(())
}

fn main() -> RunResult<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .ok_or("usage: abc-key-derivation-kat <vectors.txt>|--benchmark")?;
    if args.next().is_some() {
        return Err("expected one fixture path or --benchmark".into());
    }
    if path == "--benchmark" {
        benchmark()
    } else {
        vectors(&path)
    }
}
