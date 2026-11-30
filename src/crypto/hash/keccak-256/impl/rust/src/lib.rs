#![no_std]
#![forbid(unsafe_code)]

//! Byte-oriented keccak-256 profile.

extern crate alloc;

pub use abc_interop::Error;
use alloc::vec::Vec;

pub fn digest(input: &[u8]) -> Result<Vec<u8>, Error> {
    abc_interop::run(4, &[], input, &[], 0, 0)
}

/// Hash concatenated byte slices without assembling a temporary input buffer.
pub fn digest_parts(parts: &[&[u8]]) -> [u8; 32] {
    abc_interop::keccak256(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_preserves_legacy_padding_across_rate_boundaries() {
        let input = [0x5a; 273];
        for size in [0, 1, 135, 136, 137, 272, 273] {
            let bytes = &input[..size];
            for split in 0..=size {
                assert_eq!(
                    digest_parts(&[&bytes[..split], &[], &bytes[split..]]).as_slice(),
                    digest(bytes).unwrap()
                );
            }
        }
        assert_eq!(
            digest_parts(&[b"a", b"b", b"c"]),
            [
                0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8,
                0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f,
                0xa1, 0x2d, 0x6c, 0x45,
            ]
        );
    }
}
