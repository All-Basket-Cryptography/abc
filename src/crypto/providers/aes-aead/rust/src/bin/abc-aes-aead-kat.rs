//! Shared ABC interoperability runner.

use abc_aes_aead::{Error, Profile};
use std::{env, fs, io, path::Path};

fn hex(input: &str) -> Result<Vec<u8>, io::Error> {
    if !input.is_ascii() || !input.len().is_multiple_of(2) {
        return Err(io::Error::other("invalid hexadecimal width"));
    }
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).map_err(io::Error::other))
        .collect()
}

fn row(line: &str) -> Result<(), Box<dyn std::error::Error>> {
    let fields: Vec<_> = line.split('|').collect();
    let [profile, op, key, nonce, aad, input, expected] = fields.as_slice() else {
        return Err("expected seven fields".into());
    };
    let profile = Profile::from_id(profile).ok_or("unknown profile")?;
    let (key, nonce, aad, input) = (hex(key)?, hex(nonce)?, hex(aad)?, hex(input)?);
    let result = match *op {
        "seal" => profile.seal(&key, &nonce, &aad, &input),
        "open" => profile.open(&key, &nonce, &aad, &input),
        _ => return Err("unknown operation".into()),
    };
    match (result, *expected) {
        (Err(Error::AuthenticationFailed), "!") if *op == "open" => Ok(()),
        (Ok(actual), expected) if expected != "!" && actual == hex(expected)? => Ok(()),
        (Err(error), _) => Err(error.into()),
        _ => Err("unexpected test result".into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let file = args
        .next()
        .ok_or("usage: abc-aes-aead-kat <vectors.txt> [profile]")?;
    let selected = args.next();
    if let Some(ref id) = selected {
        Profile::from_id(id).ok_or("unknown profile filter")?;
    }
    if args.next().is_some() {
        return Err("expected only a path and optional profile".into());
    }

    let mut count = 0;
    for (index, line) in fs::read_to_string(Path::new(&file))?.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if selected
            .as_ref()
            .is_some_and(|id| line.split('|').next() != Some(id))
        {
            continue;
        }
        row(line).map_err(|error| format!("{}:{}: {error}", file, index + 1))?;
        count += 1;
    }
    if count == 0 {
        return Err("no matching vectors".into());
    }
    println!("passed {count} vectors");
    Ok(())
}
