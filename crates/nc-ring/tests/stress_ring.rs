//! Day-4 100M-item two-thread SPSC ring stress test.
//!
//! Run with: `cargo test --release -p nc-ring -- --ignored --nocapture`

#![cfg(not(loom))]

use nc_ring::channel;
use std::time::Instant;

#[test]
#[ignore]
fn stress_100m_strictly_increasing_u64() {
    let count: u64 = if cfg!(miri) {
        256
    } else if cfg!(debug_assertions) {
        100_000
    } else {
        100_000_000
    };

    let (mut tx, mut rx) = channel::<u64>(16_384);
    let start = Instant::now();

    let producer = std::thread::spawn(move || {
        for i in 0..count {
            while tx.try_push(i).is_err() {
                std::hint::spin_loop();
            }
        }
    });

    let mut expected = 0u64;
    while expected < count {
        if let Some(v) = rx.try_pop() {
            assert_eq!(v, expected, "out-of-order item at {expected}");
            expected += 1;
        } else {
            std::hint::spin_loop();
        }
    }

    producer.join().expect("producer thread panicked");
    let elapsed = start.elapsed();
    let mops = (count as f64) / elapsed.as_secs_f64() / 1_000_000.0;
    println!("nc-ring stress: {count} u64 items in {elapsed:.3?} ({mops:.2} M items/s)");
}
