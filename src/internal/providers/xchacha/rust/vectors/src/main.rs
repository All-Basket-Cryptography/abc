//! Shared ABC interoperability runner.

use std::{env, fs, io};
use xchacha20::{xor, Error, KEY_BYTES, NONCE_BYTES};
use xchacha20_poly1305::{open, seal, seal_in_place};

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
    let [profile, operation, key, nonce, counter, aad, input, expected] = fields.as_slice() else {
        return Err("expected eight fields".into());
    };
    let key: [u8; KEY_BYTES] = hex(key)?.try_into().map_err(|_| "wrong key size")?;
    let nonce: [u8; NONCE_BYTES] = hex(nonce)?.try_into().map_err(|_| "wrong nonce size")?;
    let (aad, input) = (hex(aad)?, hex(input)?);
    let result = match (*profile, *operation) {
        ("xchacha20", "xor") if aad.is_empty() => xor(&key, &nonce, counter.parse()?, &input),
        ("xchacha20-poly1305", "seal") if counter.is_empty() => {
            let packet = seal(&key, &nonce, &aad, &input)?;
            let mut detached = input;
            let tag = seal_in_place(&key, &nonce, &aad, &mut detached)?;
            detached.extend_from_slice(&tag);
            if detached != packet {
                return Err("detached encryption disagrees with combined packet".into());
            }
            Ok(packet)
        }
        ("xchacha20-poly1305", "open") if counter.is_empty() => open(&key, &nonce, &aad, &input),
        _ => return Err("unknown operation or unexpected extra input".into()),
    };
    match (result, *expected, *operation) {
        (Err(Error::CounterExhausted), "!", "xor") => Ok(()),
        (Err(Error::AuthenticationFailed), "!", "open") => Ok(()),
        (Ok(actual), expected, _) if expected != "!" && actual == hex(expected)? => Ok(()),
        (Err(error), _, _) => Err(error.into()),
        _ => Err("unexpected test result".into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let file = args
        .next()
        .ok_or("usage: abc-xchacha-kat <vectors.txt> [profile]")?;
    let selected = args.next();
    if selected
        .as_deref()
        .is_some_and(|profile| !matches!(profile, "xchacha20" | "xchacha20-poly1305"))
    {
        return Err("unknown profile filter".into());
    }
    if args.next().is_some() {
        return Err("expected only a path and optional profile".into());
    }

    let mut count = 0;
    for (index, line) in fs::read_to_string(&file)?.lines().enumerate() {
        if line.is_empty()
            || line.starts_with('#')
            || selected
                .as_ref()
                .is_some_and(|id| line.split('|').next() != Some(id))
        {
            continue;
        }
        row(line).map_err(|error| format!("{file}:{}: {error}", index + 1))?;
        count += 1;
    }
    if count == 0 {
        return Err("no matching vectors".into());
    }
    println!("passed {count} vectors");
    Ok(())
}
