#![no_std]
#![forbid(unsafe_code)]
//! OS-backed random bytes and uniform sampling from a distinct ASCII alphabet.

extern crate alloc;

use alloc::string::String;
use core::fmt;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

impl fmt::Display for EntropyUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("operating system random source failed")
    }
}

impl core::error::Error for EntropyUnavailable {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleError {
    InvalidAlphabet,
    Allocation,
    EntropyUnavailable,
}

impl fmt::Display for SampleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAlphabet => "alphabet must contain distinct ASCII bytes",
            Self::Allocation => "could not allocate the requested random string",
            Self::EntropyUnavailable => "operating system random source failed",
        })
    }
}

impl core::error::Error for SampleError {}

/// Fill a buffer from the OS random source. An entropy error clears the buffer.
pub fn fill(output: &mut [u8]) -> Result<(), EntropyUnavailable> {
    fill_from(output, |bytes| {
        getrandom::fill(bytes).map_err(|_| EntropyUnavailable)
    })
}

fn fill_from(
    output: &mut [u8],
    source: impl FnOnce(&mut [u8]) -> Result<(), EntropyUnavailable>,
) -> Result<(), EntropyUnavailable> {
    if let Err(error) = source(output) {
        output.zeroize();
        return Err(error);
    }
    Ok(())
}

/// Generate a random byte array that clears its storage on drop.
pub fn array<const N: usize>() -> Result<Zeroizing<[u8; N]>, EntropyUnavailable> {
    let mut output = Zeroizing::new([0; N]);
    fill(output.as_mut())?;
    Ok(output)
}

/// Generate `length` characters sampled uniformly from a distinct ASCII alphabet.
///
/// A one-symbol alphabet has zero entropy. For authentication codes, size the
/// public alphabet and code length to meet the application's entropy budget.
pub fn string_from_alphabet(alphabet: &[u8], length: usize) -> Result<String, SampleError> {
    sample(alphabet, length, fill)
}

fn sample(
    alphabet: &[u8],
    length: usize,
    mut source: impl FnMut(&mut [u8]) -> Result<(), EntropyUnavailable>,
) -> Result<String, SampleError> {
    if alphabet.is_empty() || alphabet.len() > 128 {
        return Err(SampleError::InvalidAlphabet);
    }
    let mut seen = [false; 128];
    for &symbol in alphabet {
        let slot = seen
            .get_mut(usize::from(symbol))
            .ok_or(SampleError::InvalidAlphabet)?;
        if core::mem::replace(slot, true) {
            return Err(SampleError::InvalidAlphabet);
        }
    }

    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| SampleError::Allocation)?;
    // The accepted byte range is a whole number of copies of the alphabet.
    let limit = 256 - 256 % alphabet.len();
    let mut bytes = Zeroizing::new([0; 32]);
    while output.len() < length {
        source(bytes.as_mut()).map_err(|_| SampleError::EntropyUnavailable)?;
        for &byte in bytes.iter() {
            let value = usize::from(byte);
            if value < limit {
                output.push(char::from(alphabet[value % alphabet.len()]));
                if output.len() == length {
                    break;
                }
            }
        }
    }
    Ok(core::mem::take(&mut *output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_clears_partial_read() {
        let mut output = [0x55; 16];
        let result = fill_from(&mut output, |partial| {
            partial[..3].fill(0x11);
            Err(EntropyUnavailable)
        });
        assert_eq!(result, Err(EntropyUnavailable));
        assert_eq!(output, [0; 16]);
    }

    #[test]
    fn rejection_sampling_retries_above_the_uniform_cutoff() {
        let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRST";
        let mut calls = 0;
        let output = sample(alphabet, 4, |bytes| {
            calls += 1;
            bytes.fill(255);
            if calls == 2 {
                bytes[..7].copy_from_slice(&[240, 239, 241, 0, 30, 255, 31]);
            }
            Ok(())
        });
        assert_eq!(output.as_deref(), Ok("T001"));
        assert_eq!(calls, 2);
    }

    #[test]
    fn rejected_alphabets_never_reach_entropy() {
        for alphabet in [b"".as_slice(), b"aa", b"\xff"] {
            assert_eq!(
                sample(alphabet, 1, |_| panic!(
                    "invalid alphabet requested entropy"
                )),
                Err(SampleError::InvalidAlphabet)
            );
        }
    }

    #[test]
    fn no_output_on_entropy_failure_after_accepting_some_symbols() {
        let mut calls = 0;
        assert_eq!(
            sample(b"ab", 33, |bytes| {
                calls += 1;
                bytes.fill(0);
                if calls == 1 {
                    Ok(())
                } else {
                    Err(EntropyUnavailable)
                }
            }),
            Err(SampleError::EntropyUnavailable)
        );
    }

    #[test]
    fn os_api_smoke() {
        assert!(array::<32>().is_ok());
        let recovery_code = string_from_alphabet(b"0123456789ABCDEFGHIJKLMNOPQRST", 15).unwrap();
        assert_eq!(recovery_code.len(), 15);
        assert!(recovery_code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(
            sample(b"ab", 0, |_| panic!("empty output requested entropy")).unwrap(),
            ""
        );
    }
}
