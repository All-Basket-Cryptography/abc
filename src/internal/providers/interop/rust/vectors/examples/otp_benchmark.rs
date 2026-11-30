use std::{hint::black_box, time::Instant};

const SECRET: &[u8] = b"12345678901234567890";
const STEP: u64 = 60_000_000;
const SECONDS: u64 = STEP * 30;
const SAMPLES: usize = 200_000;

fn measure(label: &str, mut operation: impl FnMut()) {
    for _ in 0..1_000 {
        operation();
    }
    let start = Instant::now();
    for _ in 0..SAMPLES {
        operation();
    }
    println!(
        "{label},{:.3}",
        start.elapsed().as_secs_f64() * 1e9 / SAMPLES as f64
    );
}

fn main() {
    let params = abc_totp_sha1::Params::default();
    let valid = abc_totp_sha1::generate(SECRET, SECONDS, 6).unwrap();
    let valid = std::str::from_utf8(&valid).unwrap();
    let invalid = "999999";
    assert_eq!(
        abc_totp_sha1::check(SECRET, valid, SECONDS, &params),
        Some(STEP)
    );
    assert_eq!(
        abc_totp_sha1::check(SECRET, invalid, SECONDS, &params),
        None
    );

    measure("totp_sha1_check_match", || {
        black_box(abc_totp_sha1::check(
            black_box(SECRET),
            black_box(valid),
            black_box(SECONDS),
            black_box(&params),
        ));
    });
    measure("totp_sha1_check_reject", || {
        black_box(abc_totp_sha1::check(
            black_box(SECRET),
            black_box(invalid),
            black_box(SECONDS),
            black_box(&params),
        ));
    });
    measure("hotp_sha1_generate", || {
        black_box(abc_hotp_sha1::generate(black_box(SECRET), black_box(STEP), 6).unwrap());
    });
    measure("totp_sha1_generate", || {
        black_box(abc_totp_sha1::generate(black_box(SECRET), black_box(SECONDS), 6).unwrap());
    });
    measure("totp_sha256_generate", || {
        black_box(abc_totp_sha256::generate(black_box(SECRET), black_box(SECONDS), 6).unwrap());
    });
    measure("totp_sha512_generate", || {
        black_box(abc_totp_sha512::generate(black_box(SECRET), black_box(SECONDS), 6).unwrap());
    });
}
