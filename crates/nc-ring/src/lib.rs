//! Lock-free single-producer single-consumer (SPSC) ring buffer (`nc-ring`).
//!
//! Uses `Acquire`/`Release` atomic cursor publication, Rigtorp cached remote indices,
//! 128-byte spatial-prefetcher cache padding on `x86_64`/`aarch64`, monotonic power-of-two
//! wrapping indices, and panic-safe `Drop` / `drain_batch`.
//!
//! `unsafe` is strictly isolated to this crate (`#![deny(unsafe_code)]` workspace-wide).

#![allow(unsafe_code)]

mod sync;

use std::marker::PhantomData;
use std::mem::{self, MaybeUninit, size_of};
use std::ptr::{self, NonNull};
use sync::{Arc, AtomicUsize, Ordering, UnsafeCell};

/// Default payload snaplen stored inside each `PacketSlot` (`256 - 16 = 240` bytes).
pub const DEFAULT_SNAPLEN: usize = 240;

/// Default SPSC ring capacity (`16,384 * 256 B = 4 MiB`, fits comfortably in L3).
pub const DEFAULT_RING_CAPACITY: usize = 16_384;

/// Fixed 256-byte cache-aligned packet slot (`16 B` metadata + `240 B` payload).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketSlot {
    pub ts_us: u64,
    pub wire_len: u32,
    pub cap_len: u16,
    pub link_type: u16,
    pub data: [u8; DEFAULT_SNAPLEN],
}

const _: () = assert!(size_of::<PacketSlot>() == 256);

impl Default for PacketSlot {
    #[inline]
    fn default() -> Self {
        Self {
            ts_us: 0,
            wire_len: 0,
            cap_len: 0,
            link_type: 0,
            data: [0u8; DEFAULT_SNAPLEN],
        }
    }
}

#[cfg_attr(
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "powerpc64"
    ),
    repr(align(128))
)]
#[cfg_attr(
    not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "powerpc64"
    )),
    repr(align(64))
)]
struct CachePadded<T>(T);

#[repr(C)]
struct BufMeta<T> {
    ptr: NonNull<UnsafeCell<MaybeUninit<T>>>,
    cap: usize,
    mask: usize,
}

#[repr(C)]
struct RingInner<T> {
    meta: CachePadded<BufMeta<T>>,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

// SAFETY: `Producer` (`&mut self`) exclusively writes `head` and slots in `[head, tail + cap)`,
// while `Consumer` (`&mut self`) exclusively writes `tail` and reads/consumes slots in `[tail, head)`.
// Neither handle implements `Sync` or `Clone`, enforcing single-writer ownership per side.
unsafe impl<T: Send> Send for RingInner<T> {}
// SAFETY: Shared via `Arc<RingInner<T>>` solely between the single `Producer` and single `Consumer`.
unsafe impl<T: Send> Sync for RingInner<T> {}

impl<T> Drop for RingInner<T> {
    fn drop(&mut self) {
        struct FreeSlice<T>(*mut UnsafeCell<MaybeUninit<T>>, usize);
        impl<T> Drop for FreeSlice<T> {
            fn drop(&mut self) {
                // SAFETY: `self.0` and `self.1` came directly from `Box::into_raw` on a boxed slice
                // of length `cap` in `channel_with_initial_pos`, and no references remain in `Drop`.
                unsafe {
                    drop(Box::from_raw(ptr::slice_from_raw_parts_mut(self.0, self.1)));
                }
            }
        }

        let _free = FreeSlice(self.meta.0.ptr.as_ptr(), self.meta.0.cap);

        if mem::needs_drop::<T>() {
            struct DrainRemaining<'a, T>(&'a mut RingInner<T>);
            impl<T> Drop for DrainRemaining<'_, T> {
                fn drop(&mut self) {
                    drain_unconsumed_slots(self.0);
                }
            }

            let guard = DrainRemaining(self);
            drain_unconsumed_slots(guard.0);
            mem::forget(guard);
        }
    }
}

fn drain_unconsumed_slots<T>(ring: &mut RingInner<T>) {
    let head = ring.head.0.load(Ordering::Relaxed);
    let mut tail = ring.tail.0.load(Ordering::Relaxed);
    let mask = ring.meta.0.mask;
    while tail != head {
        let idx = tail & mask;
        // Advance cursor before dropping so a panicking `T::drop` cannot cause double-drop,
        // and the `DrainRemaining` guard still drops subsequent `[tail, head)` elements on unwind.
        tail = tail.wrapping_add(1);
        ring.tail.0.store(tail, Ordering::Relaxed);
        // SAFETY: `idx < cap`, and slots in `[tail_before_step, head)` are initialized and
        // exclusively owned here since `RingInner` is being dropped with refcount 1.
        unsafe {
            (*ring.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| {
                (*slot).assume_init_drop();
            });
        }
    }
}

/// Single-producer handle for an SPSC ring buffer (`Send`, `!Sync`, `!Clone`).
///
/// ```compile_fail
/// fn assert_not_clone<T: Clone>() {}
/// assert_not_clone::<nc_ring::Producer<u64>>();
/// ```
///
/// ```compile_fail
/// fn assert_not_sync<T: Sync>() {}
/// assert_not_sync::<nc_ring::Producer<u64>>();
/// ```
pub struct Producer<T> {
    inner: Arc<RingInner<T>>,
    local_head: usize,
    cached_tail: usize,
    cap: usize,
    mask: usize,
    _not_sync: PhantomData<*mut T>,
}

/// Single-consumer handle for an SPSC ring buffer (`Send`, `!Sync`, `!Clone`).
///
/// ```compile_fail
/// fn assert_not_clone<T: Clone>() {}
/// assert_not_clone::<nc_ring::Consumer<u64>>();
/// ```
///
/// ```compile_fail
/// fn assert_not_sync<T: Sync>() {}
/// assert_not_sync::<nc_ring::Consumer<u64>>();
/// ```
pub struct Consumer<T> {
    inner: Arc<RingInner<T>>,
    local_tail: usize,
    cached_head: usize,
    mask: usize,
    _not_sync: PhantomData<*mut T>,
}

// SAFETY: `T: Send` allows moving `Producer` to a dedicated producer thread while `!Sync`/`!Clone`
// prevents concurrent shared access from multiple producer threads.
unsafe impl<T: Send> Send for Producer<T> {}
// SAFETY: `T: Send` allows moving `Consumer` to a dedicated consumer thread while `!Sync`/`!Clone`
// prevents concurrent shared access from multiple consumer threads.
unsafe impl<T: Send> Send for Consumer<T> {}

/// Creates a bounded lock-free SPSC channel with capacity `cap` (power of two `>= 2`).
pub fn channel<T>(cap: usize) -> (Producer<T>, Consumer<T>) {
    channel_with_initial_pos(cap, 0)
}

pub(crate) fn channel_with_initial_pos<T>(
    cap: usize,
    initial_pos: usize,
) -> (Producer<T>, Consumer<T>) {
    assert!(
        cap.is_power_of_two() && cap >= 2,
        "ring capacity must be a power of two >= 2 (got {cap})"
    );
    let slot_size = size_of::<UnsafeCell<MaybeUninit<T>>>();
    if let Some(max_cap) = (isize::MAX as usize).checked_div(slot_size) {
        assert!(
            cap <= max_cap,
            "ring capacity {cap} * slot_size {slot_size} overflows isize::MAX"
        );
    }

    let boxed: Box<[UnsafeCell<MaybeUninit<T>>]> = (0..cap)
        .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let ptr = NonNull::new(Box::into_raw(boxed) as *mut UnsafeCell<MaybeUninit<T>>)
        .expect("Box allocation is non-null");

    let inner = Arc::new(RingInner {
        meta: CachePadded(BufMeta {
            ptr,
            cap,
            mask: cap - 1,
        }),
        head: CachePadded(AtomicUsize::new(initial_pos)),
        tail: CachePadded(AtomicUsize::new(initial_pos)),
    });

    (
        Producer {
            inner: Arc::clone(&inner),
            local_head: initial_pos,
            cached_tail: initial_pos,
            cap,
            mask: cap - 1,
            _not_sync: PhantomData,
        },
        Consumer {
            inner,
            local_tail: initial_pos,
            cached_head: initial_pos,
            mask: cap - 1,
            _not_sync: PhantomData,
        },
    )
}

/// Error returned by `Producer::try_write_with` when the ring buffer is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingFull;

impl<T> Producer<T> {
    /// Returns the fixed capacity of the ring buffer.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Pushes `value` into the ring, returning `Err(value)` if full.
    #[inline]
    pub fn try_push(&mut self, value: T) -> Result<(), T> {
        if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
            self.cached_tail = self.inner.tail.0.load(Ordering::Acquire);
            if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
                return Err(value);
            }
        }
        let idx = self.local_head & self.mask;
        // SAFETY: `idx < cap` (`local_head & mask`), and `local_head - cached_tail < cap` (observed
        // after an `Acquire` load of `tail`) guarantees the consumer has already finished reading
        // and releasing this slot, so this producer holds exclusive mutable access to it.
        unsafe {
            (*self.inner.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| {
                (*slot).write(value);
            });
        }
        let next = self.local_head.wrapping_add(1);
        self.local_head = next;
        self.inner.head.0.store(next, Ordering::Release);
        Ok(())
    }

    /// Zero-copy initialization into the next free slot. Returns `Err(RingFull)` if full.
    ///
    /// Note: if `f` panics before returning, `head` is not published and the slot remains
    /// uninitialized for future writes.
    #[inline]
    pub fn try_write_with<F, R>(&mut self, f: F) -> Result<R, RingFull>
    where
        F: FnOnce(&mut MaybeUninit<T>) -> R,
    {
        if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
            self.cached_tail = self.inner.tail.0.load(Ordering::Acquire);
            if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
                return Err(RingFull);
            }
        }
        let idx = self.local_head & self.mask;
        // SAFETY: `idx < cap`, and `Acquire` synchronization on `tail` proves this slot is free
        // and unaliased; `head` is published with `Release` only after `f` returns normally.
        let ret =
            unsafe { (*self.inner.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| f(&mut *slot)) };
        let next = self.local_head.wrapping_add(1);
        self.local_head = next;
        self.inner.head.0.store(next, Ordering::Release);
        Ok(ret)
    }
}

impl<T> Consumer<T> {
    /// Pops the next item in FIFO order, or returns `None` if empty.
    #[inline]
    pub fn try_pop(&mut self) -> Option<T> {
        if self.local_tail == self.cached_head {
            self.cached_head = self.inner.head.0.load(Ordering::Acquire);
            if self.local_tail == self.cached_head {
                return None;
            }
        }
        let idx = self.local_tail & self.mask;
        // SAFETY: `idx < cap`, and `local_tail != cached_head` (observed after an `Acquire` load
        // of `head`) establishes a happens-before edge from the producer's slot initialization.
        // Ownership transfers out via `assume_init_read` before `tail` is released.
        let value = unsafe {
            (*self.inner.meta.0.ptr.as_ptr().add(idx)).with(|slot| (*slot).assume_init_read())
        };
        let next = self.local_tail.wrapping_add(1);
        self.local_tail = next;
        self.inner.tail.0.store(next, Ordering::Release);
        Some(value)
    }

    /// Visits up to `max` available items in place, dropping visited items and advancing
    /// `tail` only AFTER `visitor` finishes (including via a drop guard if `visitor` panics).
    #[inline]
    pub fn drain_batch<F>(&mut self, max: usize, mut visitor: F) -> usize
    where
        F: FnMut(&T),
    {
        if max == 0 {
            return 0;
        }
        let mut avail = self.cached_head.wrapping_sub(self.local_tail);
        if avail == 0 {
            self.cached_head = self.inner.head.0.load(Ordering::Acquire);
            avail = self.cached_head.wrapping_sub(self.local_tail);
            if avail == 0 {
                return 0;
            }
        }
        let n = avail.min(max);

        struct CommitGuard<'a, T> {
            consumer: &'a mut Consumer<T>,
            start_tail: usize,
            visited: usize,
        }

        impl<T> Drop for CommitGuard<'_, T> {
            fn drop(&mut self) {
                let mut cur = self.start_tail;
                let end = self.start_tail.wrapping_add(self.visited);
                if mem::needs_drop::<T>() {
                    while cur != end {
                        let idx = cur & self.consumer.mask;
                        cur = cur.wrapping_add(1);
                        // Advance `tail` with `Release` BEFORE each element drop so even a
                        // panicking `T::drop` cannot double-drop this slot on RingInner::drop.
                        self.consumer.local_tail = cur;
                        self.consumer.inner.tail.0.store(cur, Ordering::Release);
                        // SAFETY: Slot `idx` in `[start_tail, end)` was initialized by producer
                        // and has already been visited; releasing `tail` after drop is safe here
                        // because `RingInner::drop` checks `[tail, head)` if unwinding continues.
                        unsafe {
                            (*self.consumer.inner.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| {
                                (*slot).assume_init_drop();
                            });
                        }
                    }
                } else {
                    self.consumer.local_tail = end;
                    self.consumer.inner.tail.0.store(end, Ordering::Release);
                }
            }
        }

        let start_tail = self.local_tail;
        let mut guard = CommitGuard {
            consumer: self,
            start_tail,
            visited: 0,
        };

        for offset in 0..n {
            let idx = guard.start_tail.wrapping_add(offset) & guard.consumer.mask;
            // SAFETY: `offset < n <= avail`, so `Acquire` on `head` guarantees initialization,
            // and `tail` has not yet been advanced so the producer cannot overwrite `idx`.
            unsafe {
                (*guard.consumer.inner.meta.0.ptr.as_ptr().add(idx)).with(|slot| {
                    visitor((*slot).assume_init_ref());
                });
            }
            guard.visited += 1;
        }

        guard.visited
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::AtomicUsize as StdAtomicUsize;
    use std::sync::{Arc as StdArc, Mutex};

    #[test]
    fn packet_slot_layout_and_default_cap() {
        assert_eq!(size_of::<PacketSlot>(), 256);
        assert_eq!(
            DEFAULT_RING_CAPACITY * size_of::<PacketSlot>(),
            4 * 1024 * 1024
        );
        assert!(DEFAULT_RING_CAPACITY.is_power_of_two());
    }

    #[test]
    fn fifo_full_empty_and_zero_copy_write() {
        let (mut tx, mut rx) = channel::<u64>(4);
        assert_eq!(tx.capacity(), 4);
        assert_eq!(rx.try_pop(), None);

        for i in 0..4 {
            assert_eq!(tx.try_push(i), Ok(()));
        }
        assert_eq!(tx.try_push(99), Err(99));
        assert_eq!(tx.try_write_with(|slot| *slot.write(100)), Err(RingFull));

        assert_eq!(rx.try_pop(), Some(0));
        assert_eq!(rx.try_pop(), Some(1));
        assert!(tx.try_write_with(|slot| *slot.write(42) == 42).is_ok());

        assert_eq!(rx.try_pop(), Some(2));
        assert_eq!(rx.try_pop(), Some(3));
        assert_eq!(rx.try_pop(), Some(42));
        assert_eq!(rx.try_pop(), None);
    }

    #[test]
    fn wraparound_near_usize_max_preserves_order() {
        let (mut tx, mut rx) = channel_with_initial_pos::<u64>(4, usize::MAX - 2);
        for i in 0..32u64 {
            assert_eq!(tx.try_push(i), Ok(()));
            assert_eq!(rx.try_pop(), Some(i));
        }
        assert_eq!(rx.try_pop(), None);
    }

    #[test]
    #[should_panic(expected = "power of two")]
    fn rejects_non_power_of_two_capacity() {
        let _ = channel::<u64>(6);
    }

    #[test]
    #[should_panic(expected = "power of two >= 2")]
    fn rejects_capacity_one() {
        let _ = channel::<u64>(1);
    }

    struct DropTracker {
        _heap: Box<u64>,
        drops: StdArc<StdAtomicUsize>,
    }

    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.drops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn drop_tracker_no_leak_no_double_drop_when_ring_dropped_half_full() {
        let drops = StdArc::new(StdAtomicUsize::new(0));
        {
            let (mut tx, mut rx) = channel_with_initial_pos::<DropTracker>(4, usize::MAX - 1);
            for i in 0..3 {
                assert!(
                    tx.try_push(DropTracker {
                        _heap: Box::new(i),
                        drops: StdArc::clone(&drops),
                    })
                    .is_ok()
                );
            }
            // Pop one item and drop it immediately; 2 remain inside wrapped ring.
            drop(rx.try_pop().unwrap());
            assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn drain_batch_visits_wrapped_items_and_is_panic_safe() {
        let drops = StdArc::new(StdAtomicUsize::new(0));
        let (mut tx, mut rx) = channel::<DropTracker>(4);

        // Advance cursor by 2 so next 4 pushes wrap across capacity boundary [2,3,0,1]
        for i in 0..2 {
            assert!(
                tx.try_push(DropTracker {
                    _heap: Box::new(i),
                    drops: StdArc::clone(&drops),
                })
                .is_ok()
            );
            drop(rx.try_pop().unwrap());
        }
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 2);

        for i in 10..14 {
            assert!(
                tx.try_push(DropTracker {
                    _heap: Box::new(i),
                    drops: StdArc::clone(&drops),
                })
                .is_ok()
            );
        }

        let seen = Mutex::new(Vec::new());
        let res = catch_unwind(AssertUnwindSafe(|| {
            rx.drain_batch(4, |item| {
                let v = *item._heap;
                if v == 12 {
                    panic!("simulated visitor panic");
                }
                seen.lock().unwrap().push(v);
            });
        }));
        assert!(res.is_err());
        assert_eq!(*seen.lock().unwrap(), vec![10, 11]);
        // Items 10 and 11 were visited and dropped by CommitGuard; 12 and 13 remain in ring!
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(*rx.try_pop().unwrap()._heap, 12);
        assert_eq!(*rx.try_pop().unwrap()._heap, 13);
        assert!(rx.try_pop().is_none());
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 6);
    }

    struct PanicOnDrop {
        id: u64,
        panic_id: u64,
        drops: StdArc<StdAtomicUsize>,
    }

    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            self.drops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.id == self.panic_id {
                panic!("intentional drop panic on id {}", self.id);
            }
        }
    }

    #[test]
    fn panicking_element_drop_does_not_leak_backing_slice_or_double_drop() {
        let drops = StdArc::new(StdAtomicUsize::new(0));
        let res = catch_unwind(AssertUnwindSafe(|| {
            let (mut tx, _rx) = channel::<PanicOnDrop>(4);
            let _ = tx.try_push(PanicOnDrop {
                id: 1,
                panic_id: 2,
                drops: StdArc::clone(&drops),
            });
            let _ = tx.try_push(PanicOnDrop {
                id: 2,
                panic_id: 2,
                drops: StdArc::clone(&drops),
            });
            let _ = tx.try_push(PanicOnDrop {
                id: 3,
                panic_id: 2,
                drops: StdArc::clone(&drops),
            });
        }));
        assert!(res.is_err());
        // All 3 items dropped once each (Item 2 panicked; DrainRemaining dropped Item 3; FreeSlice freed Box).
        assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[test]
    fn threaded_spsc_smoke_for_miri_and_ci() {
        let count: u64 = if cfg!(miri) { 256 } else { 50_000 };
        let (mut tx, mut rx) = channel::<u64>(64);

        let prod = std::thread::spawn(move || {
            for i in 0..count {
                while tx.try_push(i).is_err() {
                    std::thread::yield_now();
                }
            }
        });

        let mut expected = 0u64;
        while expected < count {
            if let Some(v) = rx.try_pop() {
                assert_eq!(v, expected);
                expected += 1;
            } else {
                std::thread::yield_now();
            }
        }
        prod.join().unwrap();
    }
}
