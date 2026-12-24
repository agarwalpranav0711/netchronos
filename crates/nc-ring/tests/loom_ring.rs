//! Day-5 Loom model-checking suite for `nc-ring`.
//!
//! Run positive suite:
//!   `RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release`
//! Run negative (deliberately broken Relaxed) test that MUST fail under Loom:
//!   `RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release --test loom_ring -- --ignored`

#![cfg(loom)]
#![allow(unsafe_code)]

use loom::cell::UnsafeCell;
use loom::model::Builder;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;
use nc_ring::channel;
use std::mem::MaybeUninit;

fn bounded_model() -> Builder {
    let mut b = Builder::new();
    b.preemption_bound = Some(3);
    b
}

#[test]
fn loom_spsc_cap2_wraparound_fifo() {
    bounded_model().check(|| {
        let (mut tx, mut rx) = channel::<u64>(2);

        let prod = thread::spawn(move || {
            for i in 0..4u64 {
                let mut v = i;
                for _ in 0..16 {
                    match tx.try_push(v) {
                        Ok(()) => break,
                        Err(returned) => {
                            v = returned;
                            thread::yield_now();
                        }
                    }
                }
            }
        });

        let mut got = Vec::with_capacity(4);
        for _ in 0..32 {
            if got.len() == 4 {
                break;
            }
            if let Some(v) = rx.try_pop() {
                got.push(v);
            } else {
                thread::yield_now();
            }
        }
        prod.join().unwrap();
        while got.len() < 4 {
            if let Some(v) = rx.try_pop() {
                got.push(v);
            } else {
                break;
            }
        }
        assert_eq!(got, vec![0, 1, 2, 3]);
    });
}

#[test]
fn loom_spsc_cap4_zero_copy_and_drain_batch() {
    bounded_model().check(|| {
        let (mut tx, mut rx) = channel::<u64>(4);

        let prod = thread::spawn(move || {
            for i in 0..5u64 {
                for _ in 0..16 {
                    if tx
                        .try_write_with(|slot| {
                            slot.write(i * 10);
                        })
                        .is_ok()
                    {
                        break;
                    }
                    thread::yield_now();
                }
            }
        });

        let mut got = Vec::with_capacity(5);
        for _ in 0..24 {
            if got.len() == 5 {
                break;
            }
            let drained = rx.drain_batch(2, |v| got.push(*v));
            if drained == 0 {
                thread::yield_now();
            }
        }
        prod.join().unwrap();
        while got.len() < 5 {
            if let Some(v) = rx.try_pop() {
                got.push(v);
            } else {
                break;
            }
        }
        assert_eq!(got, vec![0, 10, 20, 30, 40]);
    });
}

struct LoomDropItem {
    val: u64,
    drops: Arc<AtomicUsize>,
}

impl Drop for LoomDropItem {
    fn drop(&mut self) {
        let _ = self.val;
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn loom_spsc_early_drop_both_ends_no_leak_no_double_drop() {
    bounded_model().check(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut tx, mut rx) = channel::<LoomDropItem>(4);

        let drops_p = Arc::clone(&drops);
        let prod = thread::spawn(move || {
            for i in 0..3u64 {
                let item = LoomDropItem {
                    val: i,
                    drops: Arc::clone(&drops_p),
                };
                if tx.try_push(item).is_err() {
                    break;
                }
                thread::yield_now();
            }
            drop(tx);
        });

        // Consumer pops at most one item and drops early while items remain in ring.
        for _ in 0..2 {
            if let Some(item) = rx.try_pop() {
                drop(item);
                break;
            }
            thread::yield_now();
        }
        drop(rx);
        prod.join().unwrap();

        assert_eq!(drops.load(Ordering::SeqCst), 3);
    });
}

/// Negative test: deliberately uses `Ordering::Relaxed` for `head` publish/observe.
/// Must FAIL under `loom` (`RUSTFLAGS="--cfg loom" ... -- --ignored`) with a data race
/// on `loom::cell::UnsafeCell`, proving Loom catches weak-memory payload races.
#[test]
#[ignore]
fn negative_broken_relaxed_publish_fails_under_loom() {
    loom::model(|| {
        let slot = Arc::new(UnsafeCell::new(MaybeUninit::<u64>::uninit()));
        let head = Arc::new(AtomicUsize::new(0));

        let s_p = Arc::clone(&slot);
        let h_p = Arc::clone(&head);
        let prod = thread::spawn(move || {
            s_p.with_mut(|ptr| {
                // SAFETY: Intentionally unsynchronized (Relaxed) to demonstrate Loom's race detector.
                unsafe {
                    (*ptr).write(42);
                }
            });
            // BUG: Relaxed instead of Release fails to synchronize payload write.
            h_p.store(1, Ordering::Relaxed);
        });

        for _ in 0..4 {
            // BUG: Relaxed instead of Acquire fails to establish happens-before.
            if head.load(Ordering::Relaxed) == 1 {
                let v = slot.with(|ptr| {
                    // SAFETY: Intentionally unsynchronized (Relaxed) to trigger Loom failure.
                    unsafe { (*ptr).assume_init_read() }
                });
                assert_eq!(v, 42);
                break;
            }
            thread::yield_now();
        }
        prod.join().unwrap();
    });
}
