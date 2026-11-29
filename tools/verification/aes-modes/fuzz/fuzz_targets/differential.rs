#![no_main]

use abc_aes_modes::Error;
use libfuzzer_sys::fuzz_target;
use libloading::Library;
use std::ffi::c_int;
use std::sync::OnceLock;

const KEY_BYTES: usize = 64;
const MAX_CONTEXT: usize = 64;
const MAX_INPUT: usize = 1024;
const PACKET_BYTES: usize = MAX_INPUT + 16;
const SENTINEL: u8 = 0xa5;

type Operation = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>;

struct Profile {
    key_bytes: usize,
    seal: Operation,
    open: Option<Operation>,
}

macro_rules! profile {
    ($sdk:ident, $key:expr) => {
        Profile {
            key_bytes: $key,
            seal: $sdk::seal,
            open: Some($sdk::open),
        }
    };
    ($sdk:ident, $key:expr, mac) => {
        Profile {
            key_bytes: $key,
            seal: |key, _, input| $sdk::authenticate(key, input),
            open: None,
        }
    };
}

const PROFILES: [Profile; 20] = [
    profile!(abc_aes128_cbc, 16),
    profile!(abc_aes192_cbc, 24),
    profile!(abc_aes256_cbc, 32),
    profile!(abc_aes128_ctr, 16),
    profile!(abc_aes192_ctr, 24),
    profile!(abc_aes256_ctr, 32),
    profile!(abc_aes128_cmac, 16, mac),
    profile!(abc_aes192_cmac, 24, mac),
    profile!(abc_aes256_cmac, 32, mac),
    profile!(abc_aes128_siv, 32),
    profile!(abc_aes192_siv, 48),
    profile!(abc_aes256_siv, 64),
    profile!(abc_aes128_kw, 16),
    profile!(abc_aes192_kw, 24),
    profile!(abc_aes256_kw, 32),
    profile!(abc_aes128_kwp, 16),
    profile!(abc_aes192_kwp, 24),
    profile!(abc_aes256_kwp, 32),
    profile!(abc_aes128_xts, 32),
    profile!(abc_aes256_xts, 64),
];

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

// tools.compatibility.portfolio.aes_modes_native generates this exact ABI.
type OracleCall =
    unsafe extern "C" fn(c_int, c_int, Input, Input, Input, Output, *mut usize, usize) -> c_int;

struct Oracle {
    call: OracleCall,
    _library: Library,
}

static ORACLE: OnceLock<Oracle> = OnceLock::new();

impl Oracle {
    fn load() -> Self {
        let path = std::env::var_os("ABC_AES_MODES_ORACLE").expect("set by run.mjs");
        // The runner builds this shared library from the repository's C SDKs.
        let library = unsafe { Library::new(path) }.expect("load OpenSSL C SDK bridge");
        // The owned library stays alive for every use of the resolved symbol.
        let call = *unsafe { library.get::<OracleCall>(b"abc_aes_modes_test") }
            .expect("resolve C SDK bridge");
        Self {
            call,
            _library: library,
        }
    }

    fn check(
        &self,
        id: u8,
        opening: bool,
        key: &[u8],
        context: &[u8],
        input: &[u8],
        rust: &Result<Vec<u8>, Error>,
    ) {
        // Separate mutable buffers allow checking that C never writes inputs.
        let mut c_key = [0; KEY_BYTES];
        let mut c_context = [0; MAX_CONTEXT + 1];
        let mut c_input = [0; PACKET_BYTES];
        let c_key = &mut c_key[..key.len()];
        let c_context = &mut c_context[..context.len()];
        let c_input = &mut c_input[..input.len()];
        c_key.copy_from_slice(key);
        c_context.copy_from_slice(context);
        c_input.copy_from_slice(input);

        let mut output = [SENTINEL; PACKET_BYTES];
        let mut written = usize::MAX;
        // Each view refers to a live, nonoverlapping buffer of the declared length.
        let status = unsafe {
            (self.call)(
                id.into(),
                c_int::from(opening),
                Input::new(c_key),
                Input::new(c_context),
                Input::new(c_input),
                Output {
                    data: output.as_mut_ptr(),
                    len: output.len(),
                },
                &mut written,
                1,
            )
        };
        assert_eq!(c_key, key, "profile {id} changed the C key");
        assert_eq!(c_context, context, "profile {id} changed the C context");
        assert_eq!(c_input, input, "profile {id} changed the C input");
        match status {
            0 => {
                let rust = rust.as_ref().expect("Rust rejected an input accepted by C");
                assert!(
                    written <= output.len(),
                    "profile {id} returned an invalid C output length"
                );
                assert_eq!(
                    rust,
                    &output[..written],
                    "profile {id} differs from C on opening={opening}"
                );
            }
            // The SDKs use distinct public errors for some malformed packets.
            1 | 2 => {
                assert!(
                    rust.is_err(),
                    "Rust accepted an input rejected by C for profile {id}"
                );
                assert_eq!(
                    written,
                    usize::MAX,
                    "profile {id} changed the C length on failure"
                );
            }
            _ => panic!(
                "OpenSSL oracle/provider error for profile {id}, opening={opening}: {status}"
            ),
        }
        let suffix_start = if status == 0 { written } else { 0 };
        assert!(
            output[suffix_start..].iter().all(|&byte| byte == SENTINEL),
            "profile {id} changed C output beyond the reported result"
        );
    }
}

fuzz_target!(|bytes: &[u8]| {
    // The prefix fixes the addressable key width without excluding short inputs.
    let mut header = [0; 5 + KEY_BYTES];
    let (prefix, body) = bytes.split_at(bytes.len().min(header.len()));
    header[..prefix.len()].copy_from_slice(prefix);
    let index = usize::from(header[0]) % PROFILES.len();
    let id = index as u8 + 1;
    let profile = &PROFILES[index];
    let switch = header[1] & 7;
    let context_len = usize::from(header[2]).min(MAX_CONTEXT).min(body.len());
    let (context, input) = body.split_at(context_len);
    let input = &input[..input.len().min(MAX_INPUT)];
    let position = u16::from_le_bytes([header[3], header[4]]) as usize;
    let bit = 1 << ((header[1] >> 3) & 7);
    let mut full_key = [0; KEY_BYTES];
    let key = &mut full_key[..profile.key_bytes];
    key.copy_from_slice(&header[5..5 + profile.key_bytes]);
    let oracle = ORACLE.get_or_init(Oracle::load);

    if switch == 4 {
        if let Some(open) = profile.open {
            oracle.check(id, true, key, context, input, &open(key, context, input));
        }
        return;
    }
    let counter;
    let (key, context, input) = match (switch, id) {
        (5, _) => (&key[..key.len() - 1], context, input),
        (6, 4..=6) => {
            counter = [0xff; 16];
            (&key[..], &counter[..], &input[..input.len().min(17)])
        }
        (6, 19..=20) => {
            let half = key.len() / 2;
            let (first, second) = key.split_at_mut(half);
            second.copy_from_slice(first);
            (&key[..], context, input)
        }
        (6, _) => (&key[..], context, &input[..input.len().min(15)]),
        _ => (&key[..], context, input),
    };
    // The public CMAC API has no context argument.
    let context = if profile.open.is_none() {
        &[][..]
    } else {
        context
    };
    let sealed = (profile.seal)(key, context, input);
    oracle.check(id, false, key, context, input, &sealed);
    if let (Ok(mut ciphertext), Some(open)) = (sealed, profile.open) {
        let opened = open(key, context, &ciphertext);
        oracle.check(id, true, key, context, &ciphertext, &opened);
        assert_eq!(opened.expect("sealed input must open"), input);

        if (10..=18).contains(&id) {
            let mut changed_context = Vec::new();
            let changed_context = if id <= 12 && header[1] & 0x40 != 0 {
                changed_context.extend_from_slice(context);
                // A length change also covers empty associated data.
                changed_context.push(bit);
                changed_context.as_slice()
            } else {
                let offset = position % ciphertext.len();
                ciphertext[offset] ^= bit;
                context
            };
            let rejected = open(key, changed_context, &ciphertext);
            assert_eq!(
                rejected,
                Err(Error::AuthenticationFailed),
                "profile {id} returned authenticated data after mutation"
            );
            oracle.check(id, true, key, changed_context, &ciphertext, &rejected);
        }
    }
});
