use abc_cshake128::Error;
use std::{
    env, fs,
    hint::black_box,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Inputs<'a> {
    message: &'a [u8],
    name: &'a [u8],
    custom: &'a [u8],
    key: &'a [u8],
    tuple: &'a [&'a [u8]],
    block_size: usize,
    domain: u8,
}

type Operation = fn(&Inputs<'_>, &mut [u8]) -> Result<(), Error>;
type RunResult<T> = Result<T, Box<dyn std::error::Error>>;

const PROFILES: &[(&str, Operation)] = &[
    ("cshake128", |v, output| {
        abc_cshake128::digest(v.message, v.name, v.custom, output)
    }),
    ("cshake256", |v, output| {
        abc_cshake256::digest(v.message, v.name, v.custom, output)
    }),
    ("kmac128", |v, output| {
        abc_kmac128::authenticate(v.key, v.message, v.custom, output)
    }),
    ("kmacxof128", |v, output| {
        abc_kmacxof128::authenticate(v.key, v.message, v.custom, output)
    }),
    ("kmac256", |v, output| {
        abc_kmac256::authenticate(v.key, v.message, v.custom, output)
    }),
    ("kmacxof256", |v, output| {
        abc_kmacxof256::authenticate(v.key, v.message, v.custom, output)
    }),
    ("tuplehash128", |v, output| {
        abc_tuplehash128::digest(v.tuple, v.custom, output)
    }),
    ("tuplehashxof128", |v, output| {
        abc_tuplehashxof128::digest(v.tuple, v.custom, output)
    }),
    ("tuplehash256", |v, output| {
        abc_tuplehash256::digest(v.tuple, v.custom, output)
    }),
    ("tuplehashxof256", |v, output| {
        abc_tuplehashxof256::digest(v.tuple, v.custom, output)
    }),
    ("parallelhash128", |v, output| {
        abc_parallelhash128::digest(v.message, v.block_size, v.custom, output)
    }),
    ("parallelhashxof128", |v, output| {
        abc_parallelhashxof128::digest(v.message, v.block_size, v.custom, output)
    }),
    ("parallelhash256", |v, output| {
        abc_parallelhash256::digest(v.message, v.block_size, v.custom, output)
    }),
    ("parallelhashxof256", |v, output| {
        abc_parallelhashxof256::digest(v.message, v.block_size, v.custom, output)
    }),
    ("turboshake128", |v, output| {
        abc_turboshake128::digest(v.message, v.domain, output)
    }),
    ("turboshake256", |v, output| {
        abc_turboshake256::digest(v.message, v.domain, output)
    }),
    ("kt128", |v, output| {
        abc_kt128::digest(v.message, v.custom, output)
    }),
    ("kt256", |v, output| {
        abc_kt256::digest(v.message, v.custom, output)
    }),
    ("ascon-hash256", |v, output| {
        let target: &mut [u8; 32] = output.try_into().map_err(|_| Error::InvalidLength)?;
        *target = abc_ascon_hash256::digest(v.message);
        Ok(())
    }),
    ("ascon-xof128", |v, output| {
        abc_ascon_xof128::digest(v.message, output)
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

fn check_row(line: &str) -> RunResult<()> {
    let fields = line.split('|').collect::<Vec<_>>();
    let [profile, message, name, custom, key, tuple, block_size, domain, out_len, expected] =
        fields.as_slice()
    else {
        return Err("expected ten fields".into());
    };
    let (_, run) = PROFILES
        .iter()
        .find(|(id, _)| id == profile)
        .ok_or("unknown profile")?;
    let (message, name, custom, key) = (
        decode(message)?,
        decode(name)?,
        decode(custom)?,
        decode(key)?,
    );
    let tuple = if *tuple == "-" {
        Vec::new()
    } else {
        tuple
            .split(',')
            .map(decode)
            .collect::<Result<Vec<_>, _>>()?
    };
    let tuple = tuple.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let v = Inputs {
        message: &message,
        name: &name,
        custom: &custom,
        key: &key,
        tuple: &tuple,
        block_size: block_size.parse()?,
        domain: domain.parse()?,
    };
    let mut output = vec![0xa5; out_len.parse()?];
    let result = run(&v, &mut output);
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
        check_row(line).map_err(|error| format!("line {}: {error}", index + 1))?;
        count += 1;
    }
    if count == 0 {
        return Err("fixture has no vectors".into());
    }
    println!("passed {count} vectors");
    Ok(())
}

fn benchmark() -> RunResult<()> {
    println!("profile,size,repetitions,elapsed_ns");
    for &(profile, run) in PROFILES {
        for size in [64, 4096, 65536] {
            let message = (0..size).map(|byte| (byte % 251) as u8).collect::<Vec<_>>();
            let v = Inputs {
                message: &message,
                custom: b"ABC benchmark",
                key: &[0xa5; 32],
                tuple: &[&message],
                block_size: 8192,
                domain: 0x1f,
                ..Default::default()
            };
            let mut output = [0; 32];
            let mut repetitions = 1;
            loop {
                let before = Instant::now();
                for _ in 0..repetitions {
                    run(black_box(&v), black_box(&mut output))?;
                }
                let elapsed = before.elapsed();
                if elapsed >= Duration::from_millis(25) {
                    let nanoseconds = elapsed.as_nanos();
                    println!("{profile},{size},{repetitions},{nanoseconds}");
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
        .ok_or("usage: abc-sponge-kat <vectors.txt>|--benchmark")?;
    if args.next().is_some() {
        return Err("expected one fixture path or --benchmark".into());
    }
    if path == "--benchmark" {
        benchmark()
    } else {
        vectors(&path)
    }
}
