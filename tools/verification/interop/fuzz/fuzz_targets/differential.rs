#![no_main]

use abc_interop::Error;
use libfuzzer_sys::fuzz_target;
use libloading::Library;
use std::ffi::c_int;
use std::sync::OnceLock;

const MAX_KEY: usize = 256;
const MAX_INPUT: usize = 2048;
const MAX_CONTEXT: usize = 2048;
const MAX_PBKDF2_ROUNDS: u64 = 64;
const MAX_PBKDF2_BYTES: usize = 128;
const MAX_ORDINARY_HKDF_BYTES: usize = 256;
const FIXED_WIDTHS: [usize; 12] = [20, 32, 20, 32, 20, 32, 20, 28, 28, 32, 28, 48];
const GUARD_BYTES: usize = 16;
const SENTINEL: u8 = 0xa5;

struct Invocation<'a> {
    id: u8,
    key: &'a [u8],
    input: &'a [u8],
    context: &'a [u8],
    factor: u64,
    size: usize,
}

impl<'a> Invocation<'a> {
    fn decode(bytes: &'a [u8]) -> (Self, bool, u8) {
        let mut header = [0; 16];
        let (prefix, body) = bytes.split_at(bytes.len().min(header.len()));
        header[..prefix.len()].copy_from_slice(prefix);
        let id = header[0] % 20 + 1;
        let mode = header[1];
        let key_length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let input_length = usize::from(u16::from_le_bytes([header[4], header[5]]));
        let requested = usize::from(u16::from_le_bytes([header[6], header[7]]));
        let mut factor = u64::from_le_bytes(header[8..].try_into().unwrap());
        let (mut key, rest) = body.split_at(key_length.min(MAX_KEY).min(body.len()));
        let (mut input, mut context) = rest.split_at(input_length.min(MAX_INPUT).min(rest.len()));
        context = &context[..context.len().min(MAX_CONTEXT)];

        let (size, accepted) = match id {
            1..=12 => {
                if id <= 4 {
                    key = &[];
                }
                context = &[];
                factor = 0;
                (0, true)
            }
            13..=16 => {
                input = &[];
                context = &[];
                if mode == 3 {
                    key = &key[..key.len().min(15)];
                }
                let digits = match mode {
                    1 => 5,
                    2 => 9,
                    _ => 6 + requested % 3,
                };
                (digits, key.len() >= 16 && (6..=8).contains(&digits))
            }
            17 => {
                context = &[];
                // Large positive iteration counts are never executed in a normal fuzz case.
                // The two high controls are outside the public API's admitted range.
                factor = match mode {
                    1 => 0,
                    2 => 1 << 31,
                    3 => u32::MAX.into(),
                    _ if factor > MAX_PBKDF2_ROUNDS => 1 + factor % MAX_PBKDF2_ROUNDS,
                    _ => factor,
                };
                let size = requested % (MAX_PBKDF2_BYTES + 1);
                (size, size > 0 && (1..=MAX_PBKDF2_ROUNDS).contains(&factor))
            }
            _ => {
                factor = 0;
                let limit = 255 * if id == 19 { 64 } else { 32 };
                let size = match mode {
                    1 => limit,
                    2 => limit + 1,
                    3 => limit - 1,
                    _ => requested % (MAX_ORDINARY_HKDF_BYTES + 1),
                };
                (size, size <= limit)
            }
        };
        (
            Self {
                id,
                key,
                input,
                context,
                factor,
                size,
            },
            accepted,
            mode,
        )
    }

    fn rust(&self) -> Result<Vec<u8>, Error> {
        match self.id {
            1 => abc_sha1::digest(self.input),
            2 => abc_sm3::digest(self.input),
            3 => abc_ripemd160::digest(self.input),
            4 => abc_keccak_256::digest(self.input),
            5 => abc_hmac_sha1::authenticate(self.key, self.input),
            6 => abc_hmac_sm3::authenticate(self.key, self.input),
            7 => abc_hmac_ripemd160::authenticate(self.key, self.input),
            8 => abc_hmac_sha224::authenticate(self.key, self.input),
            9 => abc_hmac_sha512_224::authenticate(self.key, self.input),
            10 => abc_hmac_sha512_256::authenticate(self.key, self.input),
            11 => abc_hmac_sha3_224::authenticate(self.key, self.input),
            12 => abc_hmac_sha3_384::authenticate(self.key, self.input),
            13 => abc_hotp_sha1::generate(self.key, self.factor, self.size),
            14 => abc_totp_sha1::generate(self.key, self.factor, self.size),
            15 => abc_totp_sha256::generate(self.key, self.factor, self.size),
            16 => abc_totp_sha512::generate(self.key, self.factor, self.size),
            17 => abc_pbkdf2_hmac_sha1::derive(self.key, self.input, self.factor as u32, self.size),
            18 => abc_hkdf_sha3_256::derive(self.key, self.input, self.context, self.size),
            19 => abc_hkdf_sha3_512::derive(self.key, self.input, self.context, self.size),
            20 => abc_hkdf_sm3::derive(self.key, self.input, self.context, self.size),
            _ => unreachable!("profile selector is reduced modulo 20"),
        }
    }

    fn capacity(&self) -> usize {
        if self.id <= 12 {
            FIXED_WIDTHS[usize::from(self.id) - 1]
        } else {
            self.size
        }
    }
}

#[repr(C)]
struct Input {
    data: *const u8,
    len: usize,
}

impl Input {
    fn new(bytes: &mut [u8]) -> Self {
        Self {
            data: bytes.as_mut_ptr(),
            len: bytes.len(),
        }
    }
}

#[repr(C)]
struct Output {
    data: *mut u8,
    len: usize,
}

// tools.compatibility.portfolio.interop_native generates this ABI.
type OracleCall =
    unsafe extern "C" fn(c_int, Input, Input, Input, u64, usize, Output, usize) -> c_int;

struct Oracle {
    call: OracleCall,
    _library: Library,
}

static ORACLE: OnceLock<Oracle> = OnceLock::new();

impl Oracle {
    fn load() -> Self {
        let path = std::env::var_os("ABC_INTEROP_ORACLE").expect("set by run.mjs");
        // The runner compiles the public C SDKs using the OpenSSL conformance bridge.
        let library = unsafe { Library::new(path) }.expect("load OpenSSL C SDK bridge");
        let call = *unsafe { library.get::<OracleCall>(b"abc_interop_test") }
            .expect("resolve C SDK bridge");
        Self {
            call,
            _library: library,
        }
    }

    fn compare(&self, case: &Invocation<'_>, accepted: bool, rust: &Result<Vec<u8>, Error>) {
        // Copy each view into a separate mutable region to check C input preservation.
        let mut copied = [0; MAX_KEY + MAX_INPUT + MAX_CONTEXT];
        let (key, rest) = copied.split_at_mut(case.key.len());
        let (input, rest) = rest.split_at_mut(case.input.len());
        let context = &mut rest[..case.context.len()];
        key.copy_from_slice(case.key);
        input.copy_from_slice(case.input);
        context.copy_from_slice(case.context);

        let capacity = case.capacity();
        let mut output = vec![SENTINEL; capacity + GUARD_BYTES];
        // All views are live and nonoverlapping, with the capacity bounded by decode.
        let status = unsafe {
            (self.call)(
                case.id.into(),
                Input::new(key),
                Input::new(input),
                Input::new(context),
                case.factor,
                case.size,
                Output {
                    data: output.as_mut_ptr(),
                    len: capacity,
                },
                1,
            )
        };
        let id = case.id;
        assert_eq!(key, case.key, "profile {id} changed the C key");
        assert_eq!(input, case.input, "profile {id} changed the C input");
        assert_eq!(context, case.context, "profile {id} changed the C context");
        if accepted {
            assert_eq!(status, 0, "profile {id} rejected by C");
            let rust = rust.as_ref().expect("Rust rejected an admitted input");
            assert_eq!(rust, &output[..capacity], "profile {id} differs from C");
            if (13..=16).contains(&id) {
                assert!(
                    rust.iter().all(u8::is_ascii_digit),
                    "profile {id} returned non-ASCII digits"
                );
            }
        } else {
            assert_eq!(status, 1, "profile {id} did not reject invalid C arguments");
            assert_eq!(
                rust,
                &Err(Error::InvalidInput),
                "profile {id} did not reject invalid Rust arguments"
            );
        }
        let first_untouched = if accepted { capacity } else { 0 };
        assert!(
            output[first_untouched..]
                .iter()
                .all(|&byte| byte == SENTINEL),
            "profile {id} wrote beyond the C result or modified rejected output",
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let (case, accepted, mode) = Invocation::decode(data);
    let result = case.rust();
    ORACLE
        .get_or_init(Oracle::load)
        .compare(&case, accepted, &result);
    if accepted && mode == 4 {
        match case.id {
            14..=16 => {
                let start = case.factor - case.factor % 30;
                let same_step = Invocation {
                    factor: start,
                    ..case
                };
                assert_eq!(
                    result,
                    same_step.rust(),
                    "TOTP changed within a 30-second step"
                );
            }
            17..=20 if case.size > 1 => {
                let size = case.size / 2;
                let prefix = Invocation { size, ..case };
                assert_eq!(
                    prefix.rust().expect("shorter KDF output was rejected"),
                    result.unwrap()[..size],
                    "shorter KDF output differs from the corresponding prefix",
                );
            }
            _ => {}
        }
    }
});
