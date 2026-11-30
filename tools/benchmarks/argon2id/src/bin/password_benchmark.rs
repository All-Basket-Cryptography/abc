use abc_argon2id::phc::{verify_password, PasswordWorkspace};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use std::hint::black_box;
use std::time::{Duration, Instant};

const SAMPLES: usize = 100;

fn elapsed(check: impl FnOnce()) -> Duration {
    let start = Instant::now();
    check();
    start.elapsed()
}

fn report(label: &str, mut sample: [Duration; SAMPLES]) {
    sample.sort_unstable();
    let mean = sample.iter().sum::<Duration>() / SAMPLES as u32;
    let median = (sample[SAMPLES / 2 - 1] + sample[SAMPLES / 2]) / 2;
    let p95 = sample[SAMPLES * 95 / 100 - 1];
    println!("{label:<18} mean {mean:.3?}, median {median:.3?}, p95 {p95:.3?}");
}

fn main() {
    let password = b"synthetic compatibility password";
    let salt = SaltString::encode_b64(b"public-test-salt").unwrap();
    let legacy = Argon2::default();
    let record = legacy.hash_password(password, &salt).unwrap().to_string();
    let mut abc_check = || {
        assert_eq!(
            verify_password(black_box(password), black_box(&record)),
            Ok(true)
        );
    };
    let mut workspace = PasswordWorkspace::default();
    let mut abc_reuse = || {
        assert_eq!(
            workspace.verify_password(black_box(password), black_box(&record)),
            Ok(true)
        );
    };
    let mut legacy_check = || {
        let parsed = PasswordHash::new(black_box(&record)).unwrap();
        legacy
            .verify_password(black_box(password), &parsed)
            .unwrap();
    };
    let mut routes: [(&str, &mut dyn FnMut()); 3] = [
        ("ABC one-shot", &mut abc_check),
        ("ABC reused", &mut abc_reuse),
        ("RustCrypto 0.5.3", &mut legacy_check),
    ];
    for (_, check) in &mut routes {
        check();
    }
    let mut samples = [[Duration::ZERO; SAMPLES]; 3];
    for sample in 0..SAMPLES {
        for offset in 0..routes.len() {
            let route = (sample + offset) % routes.len();
            samples[route][sample] = elapsed(&mut *routes[route].1);
        }
    }
    println!("{SAMPLES} checks per route, Argon2id v=19 m=19456,t=2,p=1");
    for ((label, _), sample) in routes.into_iter().zip(samples) {
        report(label, sample);
    }
}
