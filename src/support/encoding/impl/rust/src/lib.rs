#![no_std]
#![forbid(unsafe_code)]

//! Canonical Base64, Base64url, Base32, and lowercase hexadecimal byte encodings.

extern crate alloc;

use alloc::{string::String, vec::Vec};
pub use data_encoding::{DecodeError, DecodeKind};

/// A fixed alphabet and padding policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    /// Standard Base64 with padding.
    Base64,
    /// Standard Base64 without padding.
    Base64NoPad,
    /// URL-safe Base64 with padding.
    Base64Url,
    /// URL-safe Base64 without padding.
    Base64UrlNoPad,
    /// Uppercase Base32 with padding.
    Base32,
    /// Uppercase Base32 without padding.
    Base32NoPad,
    /// Lowercase hexadecimal.
    Hex,
}

pub const BASE64: Encoding = Encoding::Base64;
pub const BASE64_NO_PAD: Encoding = Encoding::Base64NoPad;
pub const BASE64_URL: Encoding = Encoding::Base64Url;
pub const BASE64_URL_NO_PAD: Encoding = Encoding::Base64UrlNoPad;
pub const BASE32: Encoding = Encoding::Base32;
pub const BASE32_NO_PAD: Encoding = Encoding::Base32NoPad;
pub const HEX: Encoding = Encoding::Hex;

impl Encoding {
    /// Encode bytes using the selected alphabet and padding.
    pub fn encode(self, bytes: &[u8]) -> String {
        self.backend().encode(bytes)
    }

    /// Decode one canonical representation using the selected alphabet and padding.
    pub fn decode(self, text: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        let text = text.as_ref();
        if matches!(self, Self::Base64 | Self::Base64Url | Self::Base32) {
            // The underlying decoder accepts concatenated padded blocks. This
            // entry point admits one encoding and requires padding to end it.
            if let Some(position) = text
                .iter()
                .position(|&byte| byte == b'=')
                .filter(|&position| text[position..].iter().any(|&byte| byte != b'='))
            {
                return Err(DecodeError {
                    position,
                    kind: DecodeKind::Padding,
                });
            }
        }
        self.backend().decode(text)
    }

    fn backend(self) -> data_encoding::Encoding {
        match self {
            Self::Base64 => data_encoding::BASE64,
            Self::Base64NoPad => data_encoding::BASE64_NOPAD,
            Self::Base64Url => data_encoding::BASE64URL,
            Self::Base64UrlNoPad => data_encoding::BASE64URL_NOPAD,
            Self::Base32 => data_encoding::BASE32,
            Self::Base32NoPad => data_encoding::BASE32_NOPAD,
            Self::Hex => data_encoding::HEXLOWER,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        let cases = [
            (b"" as &[u8], "", "", ""),
            (b"f", "Zg==", "MY======", "66"),
            (b"fo", "Zm8=", "MZXQ====", "666f"),
            (b"foo", "Zm9v", "MZXW6===", "666f6f"),
            (b"foob", "Zm9vYg==", "MZXW6YQ=", "666f6f62"),
            (b"fooba", "Zm9vYmE=", "MZXW6YTB", "666f6f6261"),
            (b"foobar", "Zm9vYmFy", "MZXW6YTBOI======", "666f6f626172"),
        ];
        for (plain, base64, base32, hex) in cases {
            let base64_no_pad = base64.trim_end_matches('=');
            let base32_no_pad = base32.trim_end_matches('=');
            for (format, expected) in [
                (BASE64, base64),
                (BASE64_NO_PAD, base64_no_pad),
                (BASE64_URL, base64),
                (BASE64_URL_NO_PAD, base64_no_pad),
                (BASE32, base32),
                (BASE32_NO_PAD, base32_no_pad),
                (HEX, hex),
            ] {
                assert_eq!(format.encode(plain), expected);
                assert_eq!(format.decode(expected).unwrap(), plain);
            }
        }
    }

    #[test]
    fn distinguishes_alphabets_and_variant_boundaries() {
        let bytes = [251, 255];
        for (format, expected) in [
            (BASE64, "+/8="),
            (BASE64_NO_PAD, "+/8"),
            (BASE64_URL, "-_8="),
            (BASE64_URL_NO_PAD, "-_8"),
            (BASE32, "7P7Q===="),
            (BASE32_NO_PAD, "7P7Q"),
            (HEX, "fbff"),
        ] {
            assert_eq!(format.encode(&bytes), expected);
            assert_eq!(format.decode(expected.as_bytes()).unwrap(), bytes);
        }

        assert!(BASE64.decode("-_8=").is_err());
        assert!(BASE64_URL.decode("+/8=").is_err());
        assert!(BASE64_NO_PAD.decode("-_8").is_err());
        assert!(BASE64_URL_NO_PAD.decode("+/8").is_err());
    }

    #[test]
    fn rejects_noncanonical_padding_and_trailing_bits() {
        for format in [BASE64, BASE64_URL] {
            for invalid in ["Zg", "Zh==", "Zg=\n", "Zg======", "Zg==Zm8=", "Zg==Zm9v"] {
                assert!(
                    format.decode(invalid).is_err(),
                    "{format:?} accepted {invalid:?}"
                );
            }
        }
        for format in [BASE64_NO_PAD, BASE64_URL_NO_PAD] {
            for invalid in ["Zg==", "Zh", "Zm9", " Zg", "A"] {
                assert!(
                    format.decode(invalid).is_err(),
                    "{format:?} accepted {invalid:?}"
                );
            }
        }
        for invalid in [
            "MY",
            "MZ======",
            "MY=====",
            "MY======MY======",
            "MY======MZXW6YTB",
        ] {
            assert!(
                BASE32.decode(invalid).is_err(),
                "BASE32 accepted {invalid:?}"
            );
        }
        for invalid in ["my", "MY======", "MZ", "M Y", "M1", "M"] {
            assert!(
                BASE32_NO_PAD.decode(invalid).is_err(),
                "BASE32_NO_PAD accepted {invalid:?}"
            );
        }
        for invalid in ["Ff", "f", "gg", "0xff", "ff\r"] {
            assert!(HEX.decode(invalid).is_err(), "HEX accepted {invalid:?}");
        }
        assert!(BASE64.decode([0xff, b'A', b'A', b'A']).is_err());
    }
}
