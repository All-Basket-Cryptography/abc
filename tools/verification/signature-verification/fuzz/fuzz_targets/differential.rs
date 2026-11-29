#![no_main]

use libfuzzer_sys::fuzz_target;
use libloading::Library;
use std::ffi::c_int;
use std::sync::OnceLock;

const MAX_FIELD_BYTES: usize = 513;
const MAX_MESSAGE_BYTES: usize = 4096;

type Verify = fn(&[u8], &[u8], &[u8]) -> bool;
const VERIFIERS: [Verify; 20] = [
    abc_rsa2048_pkcs1_sha256::verify,
    abc_rsa2048_pkcs1_sha384::verify,
    abc_rsa2048_pkcs1_sha512::verify,
    abc_rsa2048_pss_sha256::verify,
    abc_rsa2048_pss_sha384::verify,
    abc_rsa2048_pss_sha512::verify,
    abc_rsa3072_pkcs1_sha256::verify,
    abc_rsa3072_pkcs1_sha384::verify,
    abc_rsa3072_pkcs1_sha512::verify,
    abc_rsa3072_pss_sha256::verify,
    abc_rsa3072_pss_sha384::verify,
    abc_rsa3072_pss_sha512::verify,
    abc_rsa4096_pkcs1_sha256::verify,
    abc_rsa4096_pss_sha512::verify,
    abc_ecdsa_p384_sha256::verify,
    abc_ecdsa_p384_sha384::verify,
    abc_ecdsa_p384_sha512::verify,
    abc_ecdsa_p521_sha512::verify,
    abc_ecdsa_secp256k1_sha256::verify,
    abc_ecdsa_p256_sha384::verify,
];

#[repr(C)]
struct Input {
    data: *const u8,
    len: usize,
}

impl From<&[u8]> for Input {
    fn from(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }
}

type OracleVerify = unsafe extern "C" fn(c_int, Input, Input, Input, usize) -> c_int;

fn oracle() -> OracleVerify {
    static ORACLE: OnceLock<(Library, OracleVerify)> = OnceLock::new();
    ORACLE
        .get_or_init(|| {
            let path = std::env::var_os("ABC_SIGNATURE_VERIFICATION_ORACLE")
                .expect("set ABC_SIGNATURE_VERIFICATION_ORACLE to the C oracle path");
            // The runner compiles the matching C bridge. Keep it loaded for the whole campaign.
            unsafe {
                let library = Library::new(path).expect("load the OpenSSL C verification bridge");
                let verify = *library
                    .get::<OracleVerify>(b"abc_signature_verification_test")
                    .expect("resolve the C verification bridge");
                (library, verify)
            }
        })
        .1
}

struct Case<'a> {
    profile: usize,
    mode: u8,
    key: &'a [u8],
    signature: &'a [u8],
    message: &'a [u8],
}

impl<'a> Case<'a> {
    fn decode(bytes: &'a [u8]) -> Self {
        // Two bounded lengths preserve the public key and signature when libFuzzer mutates
        // the message tail. Empty and short inputs still reach both providers.
        let mut header = [0; 6];
        let (prefix, body) = bytes.split_at(bytes.len().min(header.len()));
        header[..prefix.len()].copy_from_slice(prefix);
        let key_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let signature_len = usize::from(u16::from_le_bytes([header[4], header[5]]));
        let (key, body) = body.split_at(key_len.min(MAX_FIELD_BYTES).min(body.len()));
        let (signature, message) =
            body.split_at(signature_len.min(MAX_FIELD_BYTES).min(body.len()));
        Self {
            profile: usize::from(header[0]) % VERIFIERS.len() + 1,
            mode: header[1] & 7,
            key,
            signature,
            message: &message[..message.len().min(MAX_MESSAGE_BYTES)],
        }
    }

    fn widths(&self) -> (usize, usize) {
        match self.profile {
            1..=6 => (256, 256),
            7..=12 => (384, 384),
            13..=14 => (512, 512),
            15..=17 => (97, 96),
            18 => (133, 132),
            _ => (65, 64),
        }
    }

    fn evaluate(self) {
        let (key_width, signature_width) = self.widths();
        let rsa = self.profile <= 14;
        let mut scratch = [0; MAX_FIELD_BYTES];
        let (key, signature, must_reject) = match self.mode {
            1 => (
                &self.key[..self.key.len().min(key_width - 1)],
                self.signature,
                true,
            ),
            2 => (
                self.key,
                &self.signature[..self.signature.len().min(signature_width - 1)],
                true,
            ),
            3 => {
                scratch[..self.key.len()].copy_from_slice(self.key);
                scratch[0] = if rsa { scratch[0] & 0x7f } else { 0x02 };
                (&scratch[..self.key.len()], self.signature, true)
            }
            4 if rsa => (self.key, self.key, true), // s = n is outside RSAVP1's range.
            4 => {
                let midpoint = signature_width / 2;
                let copied = self.signature.len().min(signature_width);
                scratch[..copied].copy_from_slice(&self.signature[..copied]);
                scratch[..midpoint].fill(0);
                (self.key, &scratch[..signature_width], true)
            }
            5 => {
                let copied = self.signature.len().min(signature_width);
                scratch[..copied].copy_from_slice(&self.signature[..copied]);
                (self.key, &scratch[..signature_width + 1], true)
            }
            6 if rsa => {
                scratch[..self.key.len()].copy_from_slice(self.key);
                scratch[key_width - 1] &= 0xfe;
                (&scratch[..self.key.len()], self.signature, true)
            }
            6 => {
                let midpoint = signature_width / 2;
                let copied = self.signature.len().min(midpoint);
                scratch[..copied].copy_from_slice(&self.signature[..copied]);
                (self.key, &scratch[..signature_width], true)
            }
            _ => (self.key, self.signature, false),
        };

        let rust = VERIFIERS[self.profile - 1](key, self.message, signature);
        // The C bridge receives read-only pointers to live slices and makes one synchronous call.
        let openssl = unsafe {
            oracle()(
                self.profile as c_int,
                key.into(),
                self.message.into(),
                signature.into(),
                1,
            )
        };
        assert!(
            openssl == 0 || openssl == 1,
            "unexpected C result {openssl}"
        );
        assert_eq!(
            rust,
            openssl == 1,
            "provider disagreement for profile {}, mode {}",
            self.profile,
            self.mode
        );
        if must_reject {
            assert!(
                !rust,
                "invalid signature input accepted for profile {}, mode {}",
                self.profile, self.mode
            );
        }
    }
}

fuzz_target!(|data: &[u8]| Case::decode(data).evaluate());
