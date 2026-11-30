use abc_argon2id::phc::{verify_password_with_limits, Limits, PasswordWorkspace};
use std::hint::black_box;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

const WORKERS: usize = 4;
const REQUESTS_PER_WORKER: usize = 25;
const PASSWORD: &[u8] = b"abc-test\0credential";
// Synthetic fixture generated independently with Node's OpenSSL Argon2id.
const RECORD: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "AAECAwQFBgcICQoLDA0ODw$k8Ee4w+9nyV/E+gVBmgS5mJPPhRaamgDbhGGeVcNqtM"
);

fn main() {
    let reuse = match std::env::args().nth(1).as_deref() {
        Some("one-shot") => false,
        Some("reuse") => true,
        _ => {
            eprintln!("usage: password_workers [one-shot|reuse]");
            std::process::exit(2);
        }
    };
    let limits = Limits::new(19_456, 2, 1);
    assert_eq!(
        verify_password_with_limits(PASSWORD, RECORD, &limits),
        Ok(true)
    );
    let barrier = Barrier::new(WORKERS + 1);
    let (mut latencies, elapsed) = thread::scope(|scope| {
        let threads = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    let mut workspace = PasswordWorkspace::new(limits);
                    barrier.wait();
                    std::array::from_fn::<_, REQUESTS_PER_WORKER, _>(|_| {
                        let start = Instant::now();
                        let password = black_box(PASSWORD);
                        let valid = if reuse {
                            workspace.verify_password(password, RECORD)
                        } else {
                            verify_password_with_limits(password, RECORD, &limits)
                        };
                        assert_eq!(valid, Ok(true));
                        start.elapsed()
                    })
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        let start = Instant::now();
        let latencies = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect::<Vec<Duration>>();
        (latencies, start.elapsed())
    });
    latencies.sort_unstable();
    let count = latencies.len();
    let median = (latencies[count / 2 - 1] + latencies[count / 2]) / 2;
    let p95 = latencies[(count * 95).div_ceil(100) - 1];
    let throughput = count as f64 / elapsed.as_secs_f64();
    println!(
        "{WORKERS} workers, {count} requests, {throughput:.1} req/s, median {median:.3?}, p95 {p95:.3?}"
    );
}
