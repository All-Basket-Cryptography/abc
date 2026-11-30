#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented totp-sha1 profile.

extern crate alloc;

pub use abc_interop::Error;
use abc_interop::PreparedHotpSha1;
use alloc::vec::Vec;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

pub fn generate(key: &[u8], unix_seconds: u64, digits: usize) -> Result<Vec<u8>, Error> {
    abc_interop::run(14, key, &[], &[], unix_seconds, digits)
}

/// TOTP time step and decimal-code parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params {
    period_seconds: u64,
    epoch: u64,
    digits: usize,
    skew: u8,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            period_seconds: 30,
            epoch: 0,
            digits: 6,
            skew: 1,
        }
    }
}

impl Params {
    pub fn new(period_seconds: u64, epoch: u64, digits: usize, skew: u8) -> Result<Self, Error> {
        if period_seconds == 0 || !(6..=8).contains(&digits) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            period_seconds,
            epoch,
            digits,
            skew,
        })
    }

    pub fn step(&self, unix_seconds: u64) -> Option<u64> {
        unix_seconds
            .checked_sub(self.epoch)
            .map(|seconds| seconds / self.period_seconds)
    }
}

/// Generate an ASCII decimal code at a caller-supplied time.
pub fn generate_at(secret: &[u8], unix_seconds: u64, params: &Params) -> Result<Vec<u8>, Error> {
    let step = params.step(unix_seconds).ok_or(Error::InvalidInput)?;
    abc_interop::run(13, secret, &[], &[], step, params.digits)
}

/// Return the earliest matched step in the allowed window. Store that step
/// atomically per authenticator before accepting it as a one-time code.
pub fn check(secret: &[u8], code: &str, unix_seconds: u64, params: &Params) -> Option<u64> {
    if code.len() != params.digits || !code.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let step = params.step(unix_seconds)?;
    let skew = u64::from(params.skew);
    let generator = PreparedHotpSha1::new(secret, params.digits).ok()?;
    let mut matched = Choice::from(0);
    let mut earliest_step = 0;
    for candidate in step.saturating_sub(skew)..=step.saturating_add(skew) {
        let digits = generator.code(candidate);
        let equal = digits[..params.digits].ct_eq(code.as_bytes());
        earliest_step = u64::conditional_select(&earliest_step, &candidate, equal & !matched);
        matched |= equal;
    }
    bool::from(matched).then_some(earliest_step)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_and_six_digit_window_report_the_matched_step() {
        let standard = Params::new(30, 0, 8, 0).unwrap();
        for (time, expected) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(
                generate_at(KEY, time, &standard).unwrap(),
                expected.as_bytes()
            );
            assert_eq!(check(KEY, expected, time, &standard), Some(time / 30));
        }
        let six = Params::default();
        for time in [0, 59, 60] {
            assert_eq!(check(KEY, "287082", time, &six), Some(1));
        }
        assert_eq!(check(KEY, "287082", 90, &six), None);
    }

    #[test]
    fn rejects_invalid_inputs_and_checks_unsigned_time_boundaries() {
        let params = Params::new(1, 10, 6, 1).unwrap();
        assert!(Params::new(0, 0, 6, 1).is_err());
        assert!(Params::new(30, 0, 9, 1).is_err());
        assert_eq!(check(KEY, "287082", 9, &params), None);
        for invalid in ["28708", "0287082", " 28708", "28a082", "２８７０８２"] {
            assert_eq!(check(KEY, invalid, 11, &params), None);
        }
        assert_eq!(check(b"too short", "287082", 11, &params), None);
        let max = Params::new(1, 0, 8, 1).unwrap();
        let output = generate_at(KEY, u64::MAX, &max).unwrap();
        assert!(check(KEY, core::str::from_utf8(&output).unwrap(), u64::MAX, &max).is_some());
    }

    #[test]
    fn a_code_matching_both_window_edges_returns_the_earliest_step() {
        let params = Params::default();
        assert_eq!(generate_at(KEY, 153_567 * 30, &params).unwrap(), b"468457");
        assert_eq!(generate_at(KEY, 153_569 * 30, &params).unwrap(), b"468457");
        assert_eq!(check(KEY, "468457", 153_568 * 30, &params), Some(153_567));
        assert_eq!(check(KEY, "468457", 153_569 * 30, &params), Some(153_569));
    }
}
