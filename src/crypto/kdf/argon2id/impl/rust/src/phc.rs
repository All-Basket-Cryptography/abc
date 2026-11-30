//! Password hashing and verification for Argon2id v=19 PHC records.

extern crate alloc;

use alloc::{string::String, vec::Vec};
use base64ct::{Base64Unpadded, Encoding};
use core::fmt::{self, Write};
use zeroize::{Zeroize, Zeroizing};

use super::{derive, Parameters, BLOCK_WORDS, MIN_SALT_BYTES};

const MAX_SALT_BYTES: usize = 48;
const MIN_PHC_TAG_BYTES: usize = 10;
const MAX_PHC_TAG_BYTES: usize = 64;
const MAX_PHC_BYTES: usize = 224;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidHash,
    InvalidPolicy,
    CostLimit,
    EntropyUnavailable,
    Allocation,
    Derivation(super::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHash => formatter.write_str("invalid Argon2id v=19 PHC record"),
            Self::InvalidPolicy => formatter.write_str("invalid Argon2id password policy"),
            Self::CostLimit => {
                formatter.write_str("Argon2id record exceeds verification cost limits")
            }
            Self::EntropyUnavailable => {
                formatter.write_str("operating system random source failed")
            }
            Self::Allocation => formatter.write_str("could not allocate Argon2id password storage"),
            Self::Derivation(error) => error.fmt(formatter),
        }
    }
}

impl core::error::Error for Error {}

/// Cost and output policy for newly created password records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    parameters: Parameters,
    salt_len: usize,
    tag_len: usize,
}

impl Policy {
    /// Configure generation with salts of 8–48 bytes and tags of 10–64 bytes.
    pub fn new(
        memory_kib: u32,
        iterations: u32,
        lanes: u32,
        salt_len: usize,
        tag_len: usize,
    ) -> Result<Self, Error> {
        let parameters =
            Parameters::new(memory_kib, iterations, lanes).map_err(|_| Error::InvalidPolicy)?;
        if !valid_widths(salt_len, tag_len) {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            parameters,
            salt_len,
            tag_len,
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new(19456, 2, 1, 16, 32).expect("valid default Argon2id policy")
    }
}

/// Upper bounds applied to stored parameters before allocation or derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    max_memory_kib: u32,
    max_iterations: u32,
    max_lanes: u32,
}

impl Limits {
    pub const fn new(max_memory_kib: u32, max_iterations: u32, max_lanes: u32) -> Self {
        Self {
            max_memory_kib,
            max_iterations,
            max_lanes,
        }
    }

    fn admits(self, parameters: Parameters) -> bool {
        parameters.memory_kib <= self.max_memory_kib
            && parameters.iterations <= self.max_iterations
            && parameters.lanes as u32 <= self.max_lanes
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(65536, 4, 4)
    }
}

struct Record {
    policy: Policy,
    salt: [u8; MAX_SALT_BYTES],
    tag: [u8; MAX_PHC_TAG_BYTES],
}

/// Optional per-worker verification memory governed by a fixed cost limit.
///
/// The used words are cleared after each derivation, including unwinding.
/// The allocation stays reserved until drop so subsequent verifications can
/// reuse it. Use a bounded number of workers to cap aggregate memory.
pub struct PasswordWorkspace {
    limits: Limits,
    words: Vec<u64>,
}

impl PasswordWorkspace {
    /// Create an empty workspace. The first admitted record allocates memory.
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            words: Vec::new(),
        }
    }

    /// Verify a PHC record and return `Ok(false)` for a wrong password.
    pub fn verify_password(&mut self, password: &[u8], encoded: &str) -> Result<bool, Error> {
        let record = parse(encoded, Some(self.limits))?;
        let policy = record.policy;
        let tag = calculate(password, &record.salt[..policy.salt_len], policy, self)?;
        Ok(abc_ct_eq::ct_eq(
            &tag[..policy.tag_len],
            &record.tag[..policy.tag_len],
        ))
    }

    fn prepare(&mut self, words: usize) -> Result<WipeWords<'_>, Error> {
        if self.words.len() < words {
            self.words
                .try_reserve_exact(words - self.words.len())
                .map_err(|_| Error::Allocation)?;
            self.words.resize(words, 0);
        }
        Ok(WipeWords(&mut self.words[..words]))
    }
}

impl Default for PasswordWorkspace {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Drop for PasswordWorkspace {
    fn drop(&mut self) {
        // Every initialized word has already been cleared by the active guard.
        self.words.spare_capacity_mut().zeroize();
    }
}

struct WipeWords<'a>(&'a mut [u64]);

impl Drop for WipeWords<'_> {
    fn drop(&mut self) {
        // Use the contiguous slice's bulk erasure.
        self.0.zeroize();
    }
}

fn valid_widths(salt_len: usize, tag_len: usize) -> bool {
    (MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt_len)
        && (MIN_PHC_TAG_BYTES..=MAX_PHC_TAG_BYTES).contains(&tag_len)
}

fn parse(encoded: &str, limits: Option<Limits>) -> Result<Record, Error> {
    if encoded.len() > MAX_PHC_BYTES {
        return Err(Error::InvalidHash);
    }

    let mut fields = encoded.split('$');
    if fields.next() != Some("")
        || fields.next() != Some("argon2id")
        || fields.next() != Some("v=19")
    {
        return Err(Error::InvalidHash);
    }

    let parameters = parse_parameters(fields.next().ok_or(Error::InvalidHash)?)?;
    if limits.is_some_and(|limits| !limits.admits(parameters)) {
        return Err(Error::CostLimit);
    }
    let mut salt = [0; MAX_SALT_BYTES];
    let mut tag = [0; MAX_PHC_TAG_BYTES];
    let salt_len = decode(fields.next(), &mut salt)?;
    let tag_len = decode(fields.next(), &mut tag)?;
    if fields.next().is_some() || !valid_widths(salt_len, tag_len) {
        return Err(Error::InvalidHash);
    }

    Ok(Record {
        policy: Policy {
            parameters,
            salt_len,
            tag_len,
        },
        salt,
        tag,
    })
}

fn parse_parameters(encoded: &str) -> Result<Parameters, Error> {
    let mut memory = None;
    let mut iterations = None;
    let mut lanes = None;
    for entry in encoded.split(',') {
        let (key, decimal) = entry.split_once('=').ok_or(Error::InvalidHash)?;
        let slot = match key {
            "m" => &mut memory,
            "t" => &mut iterations,
            "p" => &mut lanes,
            _ => return Err(Error::InvalidHash),
        };
        if decimal.is_empty()
            || (decimal.len() > 1 && decimal.starts_with('0'))
            || !decimal.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(Error::InvalidHash);
        }
        let value = decimal.parse::<u32>().map_err(|_| Error::InvalidHash)?;
        if slot.replace(value).is_some() {
            return Err(Error::InvalidHash);
        }
    }

    Parameters::new(
        memory.ok_or(Error::InvalidHash)?,
        iterations.ok_or(Error::InvalidHash)?,
        lanes.ok_or(Error::InvalidHash)?,
    )
    .map_err(|_| Error::InvalidHash)
}

fn decode(field: Option<&str>, output: &mut [u8]) -> Result<usize, Error> {
    Base64Unpadded::decode(field.ok_or(Error::InvalidHash)?, output)
        .map(|bytes| bytes.len())
        .map_err(|_| Error::InvalidHash)
}

fn calculate(
    password: &[u8],
    salt: &[u8],
    policy: Policy,
    workspace: &mut PasswordWorkspace,
) -> Result<Zeroizing<[u8; MAX_PHC_TAG_BYTES]>, Error> {
    if u32::try_from(password.len()).is_err() {
        return Err(Error::Derivation(super::Error::InputTooLong));
    }
    // Parameters already ensure that the complete workspace fits in a slice.
    let words = policy.parameters.workspace_blocks() * BLOCK_WORDS;
    let active = workspace.prepare(words)?;
    let (blocks, _) = active.0.as_chunks_mut::<BLOCK_WORDS>();
    let mut tag = Zeroizing::new([0; MAX_PHC_TAG_BYTES]);
    derive(
        password,
        salt,
        &[],
        &[],
        policy.parameters,
        &mut tag[..policy.tag_len],
        blocks,
    )
    .map_err(Error::Derivation)?;
    Ok(tag)
}

/// Generate a PHC record with a fresh OS-generated salt.
pub fn hash_password(password: &[u8], policy: &Policy) -> Result<String, Error> {
    let mut salt = [0; MAX_SALT_BYTES];
    let salt = &mut salt[..policy.salt_len];
    abc_os_rng::fill(salt).map_err(|_| Error::EntropyUnavailable)?;
    hash_with_salt(password, salt, policy)
}

fn hash_with_salt(password: &[u8], salt: &[u8], policy: &Policy) -> Result<String, Error> {
    let tag = calculate(password, salt, *policy, &mut PasswordWorkspace::default())?;
    let mut salt_text = [0; 64];
    let mut tag_text = [0; 86];
    let salt = Base64Unpadded::encode(salt, &mut salt_text).expect("PHC salt fits");
    let tag = Base64Unpadded::encode(&tag[..policy.tag_len], &mut tag_text).expect("PHC tag fits");
    let mut output = String::new();
    output
        .try_reserve_exact(MAX_PHC_BYTES)
        .map_err(|_| Error::Allocation)?;
    let parameters = policy.parameters;
    write!(
        output,
        "$argon2id$v=19$m={},t={},p={}${salt}${tag}",
        parameters.memory_kib, parameters.iterations, parameters.lanes
    )
    .expect("write to String");
    Ok(output)
}

/// Verify using `Limits::default()`. A wrong password returns `Ok(false)`.
pub fn verify_password(password: &[u8], encoded: &str) -> Result<bool, Error> {
    verify_password_with_limits(password, encoded, &Limits::default())
}

/// Verify using caller-controlled work limits. Malformed or unaffordable
/// records return an error.
pub fn verify_password_with_limits(
    password: &[u8],
    encoded: &str,
    limits: &Limits,
) -> Result<bool, Error> {
    PasswordWorkspace::new(*limits).verify_password(password, encoded)
}

/// Report whether a record's exact profile differs from the generation policy.
/// Call after successful authentication before replacing a stored record.
pub fn needs_rehash(encoded: &str, policy: &Policy) -> bool {
    parse(encoded, None).map_or(true, |record| record.policy != *policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"abc-test\0credential";
    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    // Synthetic fixture generated independently with Node's OpenSSL Argon2id.
    const DEFAULT_COST_RECORD: &str = concat!(
        "$argon2id$v=19$m=19456,t=2,p=1$",
        "AAECAwQFBgcICQoLDA0ODw$k8Ee4w+9nyV/E+gVBmgS5mJPPhRaamgDbhGGeVcNqtM"
    );

    #[test]
    fn default_cost_and_raw_password_bytes_match_independent_provider() {
        let policy = Policy::default();
        assert_eq!(
            hash_with_salt(PASSWORD, &SALT, &policy).as_deref(),
            Ok(DEFAULT_COST_RECORD)
        );
        assert_eq!(verify_password(PASSWORD, DEFAULT_COST_RECORD), Ok(true));
        assert_eq!(verify_password(b"abc-test", DEFAULT_COST_RECORD), Ok(false));
        assert!(!needs_rehash(DEFAULT_COST_RECORD, &policy));
    }

    #[test]
    fn generated_records_verify_with_their_policy() {
        let policy = Policy::new(32, 2, 2, 24, 48).unwrap();
        let encoded = hash_password(PASSWORD, &policy).unwrap();
        let next = hash_password(PASSWORD, &policy).unwrap();
        let first_record = parse(&encoded, None).unwrap();
        let next_record = parse(&next, None).unwrap();
        assert_ne!(first_record.salt, next_record.salt);
        let limits = Limits::new(32, 2, 2);
        assert_eq!(
            verify_password_with_limits(PASSWORD, &encoded, &limits),
            Ok(true)
        );
        assert_eq!(
            verify_password_with_limits(b"", &encoded, &limits),
            Ok(false)
        );
        assert!(!needs_rehash(&encoded, &policy));
        assert!(needs_rehash(&encoded, &Policy::default()));
    }

    #[test]
    fn reusable_workspace_clears_each_result_and_admits_costs_before_allocation() {
        let mut workspace = PasswordWorkspace::new(Limits::new(32, 2, 2));
        assert_eq!(
            workspace.verify_password(PASSWORD, DEFAULT_COST_RECORD),
            Err(Error::CostLimit)
        );
        assert!(workspace.words.is_empty());

        let policy = Policy::new(32, 2, 2, 16, 32).unwrap();
        let encoded = hash_with_salt(PASSWORD, &SALT, &policy).unwrap();
        assert_eq!(workspace.verify_password(PASSWORD, &encoded), Ok(true));
        assert!(workspace.words.iter().all(|&word| word == 0));
        assert_eq!(workspace.verify_password(b"wrong", &encoded), Ok(false));
        assert!(workspace.words.iter().all(|&word| word == 0));
    }

    #[test]
    fn caps_reject_each_unaffordable_parameter() {
        for limits in [
            Limits::new(19455, 2, 1),
            Limits::new(19456, 1, 1),
            Limits::new(19456, 2, 0),
        ] {
            assert_eq!(
                verify_password_with_limits(PASSWORD, DEFAULT_COST_RECORD, &limits),
                Err(Error::CostLimit)
            );
        }
        let enlarged = DEFAULT_COST_RECORD.replace("m=19456", "m=1000000000");
        assert_eq!(verify_password(PASSWORD, &enlarged), Err(Error::CostLimit));
    }

    #[test]
    fn parser_rejects_bad_costs_and_noncanonical_encodings() {
        for (original, replacement) in [
            ("argon2id", "argon2i"),
            ("v=19", "v=16"),
            ("p=1", "p=1,p=1"),
            ("p=1", "p=0"),
            ("p=1", "p=01"),
            ("p=1", "p=+1"),
            ("p=1", "x=1"),
            ("m=19456", "m=4294967296"),
            ("DA0ODw", "DA0ODx"),
            ("DA0ODw", "DA0ODw="),
            ("DA0ODw", "DA0O Dw"),
            ("4w+9", "4w-9"),
            ("NqtM", "NqtN"),
        ] {
            let tampered = DEFAULT_COST_RECORD.replace(original, replacement);
            assert_eq!(
                verify_password(PASSWORD, &tampered),
                Err(Error::InvalidHash)
            );
            assert!(needs_rehash(&tampered, &Policy::default()));
        }
        assert_eq!(verify_password(PASSWORD, ""), Err(Error::InvalidHash));
        let mut extended = String::from(DEFAULT_COST_RECORD);
        extended.push('$');
        assert_eq!(
            verify_password(PASSWORD, &extended),
            Err(Error::InvalidHash)
        );
    }
}
