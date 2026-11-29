use abc_extended_crypto::*;

macro_rules! verify_tag {
    ($module:ident) => {{
        let mut tag = $module::authenticate(b"key", b"input");
        assert!($module::verify(b"key", b"input", &tag));
        let final_byte = &mut tag[$module::TAG_BYTES - 1];
        *final_byte ^= 1;
        assert!(!$module::verify(b"key", b"input", &tag));
    }};
}

#[test]
fn full_hmac_verification() {
    verify_tag!(hmac_sha384);
    verify_tag!(hmac_sha512);
    verify_tag!(hmac_sha3_256);
    verify_tag!(hmac_sha3_512);
}

macro_rules! check_hkdf_limits {
    ($module:ident) => {{
        let mut rejected = [0x55; $module::MAX_OUTPUT_BYTES + 1];
        assert_eq!(
            $module::derive(b"ikm", b"salt", b"info", &mut rejected),
            Err(DeriveError::InvalidOutputLength)
        );
        assert!(rejected.iter().all(|&byte| byte == 0x55));
    }};
}

#[test]
fn excessive_hkdf_length_preserves_output() {
    check_hkdf_limits!(hkdf_sha384);
    check_hkdf_limits!(hkdf_sha512);
}

macro_rules! check_pbkdf2_limits {
    ($module:ident) => {{
        let mut output = [0x55; 1];
        for rounds in [0, $module::MAX_ITERATIONS + 1] {
            assert_eq!(
                $module::derive(b"password", b"salt", rounds, &mut output),
                Err(DeriveError::InvalidIterationCount)
            );
            assert_eq!(output, [0x55]);
        }
        assert_eq!(
            $module::derive(b"password", b"salt", 1, &mut output[..0]),
            Err(DeriveError::InvalidOutputLength)
        );
    }};
}

#[test]
fn invalid_pbkdf2_arguments_preserve_output() {
    check_pbkdf2_limits!(pbkdf2_hmac_sha384);
    check_pbkdf2_limits!(pbkdf2_hmac_sha512);
}
