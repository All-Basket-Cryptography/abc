use abc_extended_crypto::*;
use std::env;
use std::error::Error;
use std::fs;

type TestResult<T> = Result<T, Box<dyn Error>>;

fn hex(text: &str) -> TestResult<Vec<u8>> {
    let (bytes, odd) = text.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return Err("odd-length hex field".into());
    }
    bytes
        .iter()
        .map(|&[high, low]| {
            let nibble = |byte| match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err("invalid lowercase hex digit"),
            };
            Ok(nibble(high)? << 4 | nibble(low)?)
        })
        .collect()
}

fn number<T: Default + std::str::FromStr<Err = std::num::ParseIntError>>(
    text: &str,
) -> TestResult<T> {
    if text.is_empty() {
        Ok(T::default())
    } else {
        Ok(text.parse()?)
    }
}

fn array<const LENGTH: usize>(input: &[u8]) -> TestResult<&[u8; LENGTH]> {
    input
        .try_into()
        .map_err(|_| "wrong fixed input length".into())
}

fn kat(line: &str) -> TestResult<()> {
    let [profile, op, key, input, salt, info, nonce, aad, rounds, length, expected] =
        <[&str; 11]>::try_from(line.split('|').collect::<Vec<_>>())
            .map_err(|_| "wrong field count")?;

    let key = hex(key)?;
    let mut input = hex(input)?;
    let salt = hex(salt)?;
    let info = hex(info)?;
    let nonce = hex(nonce)?;
    let aad = hex(aad)?;
    let rounds = number(rounds)?;
    let length = number(length)?;
    let expected = if expected == "!" {
        None
    } else {
        Some(hex(expected)?)
    };

    let actual = match (profile, op) {
        ("sha224", "hash") => Some(sha224::digest(&input).to_vec()),
        ("sha384", "hash") => Some(sha384::digest(&input).to_vec()),
        ("sha512-224", "hash") => Some(sha512_224::digest(&input).to_vec()),
        ("sha512-256", "hash") => Some(sha512_256::digest(&input).to_vec()),
        ("sha3-224", "hash") => Some(sha3_224::digest(&input).to_vec()),
        ("sha3-384", "hash") => Some(sha3_384::digest(&input).to_vec()),
        ("sha3-512", "hash") => Some(sha3_512::digest(&input).to_vec()),
        ("blake2s", "hash") => Some(blake2s::digest(&input).to_vec()),
        ("shake128", "hash") => {
            let mut output = vec![0; length];
            shake128::digest(&input, &mut output);
            Some(output)
        }
        ("hmac-sha384", "mac") => Some(hmac_sha384::authenticate(&key, &input).to_vec()),
        ("hmac-sha512", "mac") => Some(hmac_sha512::authenticate(&key, &input).to_vec()),
        ("hmac-sha3-256", "mac") => Some(hmac_sha3_256::authenticate(&key, &input).to_vec()),
        ("hmac-sha3-512", "mac") => Some(hmac_sha3_512::authenticate(&key, &input).to_vec()),
        ("hkdf-sha384", "derive") => {
            let mut output = vec![0; length];
            hkdf_sha384::derive(&key, &salt, &info, &mut output)?;
            Some(output)
        }
        ("hkdf-sha512", "derive") => {
            let mut output = vec![0; length];
            hkdf_sha512::derive(&key, &salt, &info, &mut output)?;
            Some(output)
        }
        ("pbkdf2-hmac-sha384", "derive") => {
            let mut output = vec![0; length];
            pbkdf2_hmac_sha384::derive(&key, &salt, rounds, &mut output)?;
            Some(output)
        }
        ("pbkdf2-hmac-sha512", "derive") => {
            let mut output = vec![0; length];
            pbkdf2_hmac_sha512::derive(&key, &salt, rounds, &mut output)?;
            Some(output)
        }
        ("aes128", "encrypt") => Some(aes128::encrypt(array(&key)?, array(&input)?).to_vec()),
        ("aes128", "decrypt") => Some(aes128::decrypt(array(&key)?, array(&input)?).to_vec()),
        ("aes192", "encrypt") => Some(aes192::encrypt(array(&key)?, array(&input)?).to_vec()),
        ("aes192", "decrypt") => Some(aes192::decrypt(array(&key)?, array(&input)?).to_vec()),
        ("aes128-gcm", "seal") => {
            let tag = aes128_gcm::seal_in_place(array(&key)?, array(&nonce)?, &aad, &mut input)?;
            input.extend_from_slice(&tag);
            Some(input)
        }
        ("aes128-gcm", "open") => {
            let tag_at = input
                .len()
                .checked_sub(aes128_gcm::TAG_BYTES)
                .ok_or("missing tag")?;
            let tag = input.split_off(tag_at);
            let ciphertext = input.clone();
            match aes128_gcm::open_in_place(
                array(&key)?,
                array(&nonce)?,
                &aad,
                &mut input,
                array(&tag)?,
            ) {
                Ok(()) => Some(input),
                Err(aes128_gcm::Error::AuthenticationFailed) if input == ciphertext => None,
                Err(aes128_gcm::Error::AuthenticationFailed) => {
                    return Err("authentication failure changed ciphertext".into());
                }
                Err(error) => return Err(error.into()),
            }
        }
        _ => return Err(format!("unsupported operation {profile}/{op}").into()),
    };
    if actual != expected {
        return Err(format!("result mismatch for {profile}/{op}").into());
    }
    Ok(())
}

fn main() -> TestResult<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .ok_or("usage: abc-extended-kat <fixture path> [profile]")?;
    let filter = args
        .next()
        .map(|value| value.into_string().map_err(|_| "invalid profile"))
        .transpose()?;
    if args.next().is_some() {
        return Err("usage: abc-extended-kat <fixture path> [profile]".into());
    }

    let vectors = fs::read_to_string(path)?;
    let mut count = 0;
    for (index, line) in vectors.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(profile) = filter.as_deref() {
            if line.split('|').next() != Some(profile) {
                continue;
            }
        }
        kat(line).map_err(|error| format!("line {}: {error}", index + 1))?;
        count += 1;
    }
    if count == 0 {
        return Err("no matching vectors".into());
    }
    println!("passed {count} vectors");
    Ok(())
}
