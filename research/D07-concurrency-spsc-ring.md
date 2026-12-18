# D07: Concurrency & the Lock-Free SPSC Ring Buffer

- **Domain:** 7 — Concurrency & Lock-Free SPSC Ring Buffer (`crates/nc-ring`)
- **Priority:** P0 (Foundational hot-path primitive; Week 1 Days 5–6)
- **Date:** 2026-12-14
- **Target Hardware:** ASUS Vivobook, Intel Core i5-13420H (x86-64 Raptor Lake-H, 8C/12T: 4 P-cores w/ Hyper-Threading + 4 E-cores), Windows 11 + WSL2 Ubuntu-22.04
- **Toolchain:** Rust `1.97.1` (stable) + `nightly` (`miri`, `clippy`, `rustfmt`)
- **Source of Truth Reviewed:** [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (especially [Section 7](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L166-L210), [Section 8](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L213-L255), [Section 9](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L258-L348), [Section 18–21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L681-L837), and [Section 25](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L903-L911))

---

## Executive Summary

NetChronos splits packet ingest into a non-blocking **capture thread** (producer) and a **writer/analysis thread** (consumer) connected by a bounded Single-Producer Single-Consumer (SPSC) ring buffer (`nc-ring`). Because there is strictly one writer per cursor (`head` owned by the producer, `tail` owned by the consumer), SPSC eliminates Compare-And-Swap (CAS) loops and lock contention entirely.

However, reviewing [`about.md` Section 9](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L278-L335) exposes **five concrete defects** in the handbook's starter `Ring<T>` sketch—including **safe-Rust data race UB** (`&self` on `Arc<Ring<T>>`), a missing `Drop` implementation that leaks unconsumed items, 64-byte padding vulnerable to Intel's 128-byte spatial prefetcher on the i5-13420H, uncached cross-core atomic loads on every push/pop, and by-value double-copying instead of zero-copy slot writes—plus a **snaplen/slot-size mismatch** in [`about.md` Section 8](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222) (`14 + 60 + 60 = 134 > 128` bytes). This document establishes the formal memory-model rules, cache-line architecture, `loom`/`Miri` verification strategy, and concrete fixes required before writing `crates/nc-ring`.

---

## A. Rust / C++20 Memory Model for SPSC

Rust inherits the C++20 memory model for atomics (`std::sync::atomic`). Two core definitions govern SPSC correctness:

1. **Modification Order:** Every individual atomic object (`head`, `tail`) has a single total modification order agreed upon by all threads.
2. **Synchronizes-With & Happens-Before:** A `Release` store $S$ to an atomic variable $X$ **synchronizes-with** an `Acquire` load $L$ of $X$ that observes the value written by $S$ (or a value later in $X$'s release sequence). When $S$ synchronizes-with $L$, every memory write sequenced before $S$ **happens-before** every memory read/write sequenced after $L$.

### A.1 Atomic Orderings in `std::sync::atomic::Ordering`

| Ordering | Valid Operations | Compiler Guarantee | Hardware Guarantee | Needed in SPSC? |
|---|---|---|---|---|
| `Relaxed` | Load, Store, RMW | Atomicity of single variable only; compiler may reorder surrounding non-atomic/atomic accesses | No cross-address ordering (`MOV` on x86-64; `LDR`/`STR` on ARM64) | Only when loading the thread's **own** cursor (or telemetry counters) |
| `Acquire` | Load, RMW, Fence | Prevents hoisting subsequent reads/writes above this load | One-way downward barrier (`MOV` on x86-64; `LDAR` on ARM64) | **Yes** — reading remote thread's `head` or `tail` |
| `Release` | Store, RMW, Fence | Prevents sinking prior reads/writes below this store | One-way upward barrier (`MOV` on x86-64; `STLR` on ARM64) | **Yes** — publishing updated `head` or `tail` |
| `AcqRel` | RMW, Fence only | Combines `Acquire` + `Release` on a read-modify-write | Hardware barrier on RMW (`lock` / `LDXR`+`STLXR`) | No (SPSC uses zero RMWs on indices) |
| `SeqCst` | Load, Store, RMW, Fence | `Acquire`/`Release` plus single global total order across all `SeqCst` operations | `XCHG` or `MOV`+`MFENCE` on x86-64 stores; `LDAR`/`STLR` on ARM64 | **No** — wasted `MFENCE`/`XCHG` store cost on x86-64 |

### A.2 Why `Acquire`/`Release` Is Necessary and Sufficient for SPSC

An SPSC ring buffer is a two-edge handshake over non-atomic slot memory `buf[i]`:

```text
PRODUCER (Capture Thread)                      CONSUMER (Writer Thread)
─────────────────────────                      ────────────────────────
1. tail_cached check (or tail.load(Acquire))   1. head_cached check (or head.load(Acquire))
       │ (ensures consumer finished reading)          │ (synchronizes-with Producer's Release)
       ▼                                              ▼
2. Write buf[head & mask]  (non-atomic)        2. Read buf[tail & mask]  (non-atomic)
       │ (sequenced-before)                           │ (sequenced-before)
       ▼                                              ▼
3. head.store(head + 1, Release) ════════════► 3. tail.store(tail + 1, Release)
                                  ▲                   │
                                  └───────────────────┘
                                  synchronizes-with on next lap
```

- **Forward edge (slot data transfer):** Producer writes slot `i` $\xrightarrow{\text{sequenced-before}}$ `head.store(Release)` $\xrightarrow{\text{synchronizes-with}}$ `head.load(Acquire)` $\xrightarrow{\text{sequenced-before}}$ Consumer reads slot `i`. By transitivity, Producer's write **happens-before** Consumer's read—so there is **no data race UB**.
- **Backward edge (slot reclamation):** Consumer reads slot `i` $\xrightarrow{\text{sequenced-before}}$ `tail.store(Release)` $\xrightarrow{\text{synchronizes-with}}$ `tail.load(Acquire)` $\xrightarrow{\text{sequenced-before}}$ Producer overwrites slot `i` on the next lap.
- **Why `SeqCst` is unnecessary:** `SeqCst` only provides observable value beyond `Acquire`/`Release` when two or more threads independently store to *different* atomics and then load each other's writes (`StoreLoad` ordering, e.g., Dekker's algorithm or work-stealing deque `pop`/`steal`). SPSC never relies on `StoreLoad` ordering across threads; each slot transitions strictly along `Producer -> Consumer -> Producer` causal chains. On x86-64, making `head.store` `SeqCst` emits `XCHG` or `MOV` + `MFENCE`, draining the CPU store buffer needlessly on every published packet batch.

### A.3 What Happens With `Relaxed` on x86-64 vs ARM64 / Apple Silicon

Hardware memory models explain why `Ordering::Relaxed` bugs routinely pass CI on x86-64 laptops and corrupt memory in production on ARM64:

| Operation | x86-64 (TSO: Total Store Order) | ARM64 / Apple Silicon (Weakly Ordered) |
|---|---|---|
| `Relaxed` load / store | `MOV` | `LDR` / `STR` |
| `Acquire` load | `MOV` | `LDAR` |
| `Release` store | `MOV` | `STLR` |
| `SeqCst` store | `XCHG` or `MOV` + `MFENCE` | `STLR` |
| `SeqCst` load | `MOV` | `LDAR` |

- **On x86-64 (i5-13420H):** Hardware enforces **TSO**, which guarantees **StoreStore**, **LoadLoad**, and **LoadStore** ordering in silicon (stores enter a FIFO store buffer and drain to coherent L1 in program order; loads are never reordered past older loads or younger stores). Only **StoreLoad** can reorder in x86 hardware. Therefore, if a buggy SPSC queue uses `Ordering::Relaxed` on `head.store` and `head.load`, x86 hardware *still* delivers slot bytes before the `head` index becomes visible—**unless** LLVM/rustc reorders instructions at compile time. In tight tests, LLVM often keeps the store order intact, hiding the bug across billions of runs.
- **On ARM64 (Apple M-series, AWS Graviton, Raspberry Pi):** Hardware freely reorders independent `STR` and `LDR` instructions across cores and store queues when barriers (`STLR`/`LDAR`/`dmb ish`) are omitted. With `Relaxed`:
  1. The producer's `STR` to `head` can become visible in another core's L1 before the multi-byte `STR` sequence writing the 256B `PacketSlot` completes (**StoreStore hazard** $\rightarrow$ consumer reads uninitialized/stale packet bytes from the previous lap!).
  2. Even if the producer uses `Release` (`STLR`), a consumer using `Relaxed` (`LDR`) can speculatively load `buf[tail & mask]` *before* confirming `head` advanced (**LoadLoad hazard** $\rightarrow$ torn/stale packet!).
  3. Under Rust's abstract machine, both cases are immediate **Undefined Behavior (data race)** regardless of CPU—which is why `loom` rejects `Relaxed` immediately even when run on your x86-64 laptop.

---

## B. False Sharing, Cache-Line Padding & Hybrid CPU Topology

### B.1 MESI Coherency & False Sharing

Modern CPUs maintain cache coherence at cache-line granularity via MESI/MOESI protocols. When the producer writes `head`, its core issues a **Read-For-Ownership (RFO)**, putting that cache line in **Modified (`M`)** state and invalidating all **Shared (`S`)** copies in other cores' L1/L2 caches. If `tail` (written by the consumer) or read-often ring metadata shares that coherency unit with `head`, both cores repeatedly steal ownership of the same line back and forth—degrading throughput by an order of magnitude even though `head` and `tail` are distinct variables.

### B.2 Why `#[repr(align(64))]` Is Not Enough (`128` Bytes vs `64` Bytes)

[`about.md` line 284](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L284-L285) uses `#[repr(align(64))]`. That matches physical cache-line width on x86-64, but leaves two real hardware traps:

1. **Intel L2 Spatial Prefetcher (directly affects the i5-13420H):** Since Sandy Bridge and continuing on 13th-Gen Raptor Lake-H, Intel's L2 spatial prefetcher (Adjacent Cache-Line Prefetcher) pairs aligned 64-byte lines into **128-byte aligned sectors**. Accessing one 64-byte line triggers a speculative prefetch of its adjacent 64-byte partner in the same 128-byte aligned pair. Placing `head` at offset `64` and `tail` at offset `128` (or `metadata` at `0` and `head` at `64`) puts them inside the same 128-byte prefetcher window, re-introducing cross-core coherency traffic.
2. **Apple Silicon (`aarch64`):** Apple M1–M4 processors have **native 128-byte physical L1/L2 cache lines**. Under `#[repr(align(64))]`, `head` and `tail` literally sit on the exact same physical cache line on Apple Silicon.

`crossbeam_utils::CachePadded` (verified in `crossbeam-utils 0.8.23`) encodes exact architecture-specific alignments:
- `x86_64`, `aarch64`, `powerpc64`: **`128` bytes**
- `s390x`: **`256` bytes**
- `arm`, `mips`, `sparc`: **`32` bytes**
- All other targets: **`64` bytes**

For `nc-ring` (zero runtime dependencies), replicate this exact `#[cfg_attr(...)]` `CachePadded<T>` wrapper in 12 lines so `nc-ring` gets `128`-byte isolation on x86-64 and ARM64 without pulling external runtime crates.

### B.3 Subtle Layout Trap: Isolate Read-Only Metadata and Heap Slots Too

Padding `head` and `tail` alone is insufficient if `buf` pointer and `mask` sit right before `head` on the same 128B sector—or if `tail` sits next to unrelated fields. Correct `#[repr(C)]` layout for `RingInner<T>`:

```rust
#[repr(C)]
struct RingInner<T> {
    // 128B-isolated immutable metadata (never written after init -> stays Shared in all L1s)
    buf_meta: CachePadded<BufMeta<T>>,
    // 128B-isolated producer-written index
    head: CachePadded<AtomicUsize>,
    // 128B-isolated consumer-written index
    tail: CachePadded<AtomicUsize>,
}
```

Because `buf` itself is a separate heap allocation (`NonNull<UnsafeCell<MaybeUninit<T>>>`), its slots never share a cache line with `head` or `tail`.

### B.4 Hybrid CPU Topology Notes: Intel Core i5-13420H

The builder's i5-13420H (Raptor Lake-H, 8C/12T) has an asymmetric cache topology:
- **4 P-cores (8 threads w/ Hyper-Threading):** Each P-core owns a private **1.25 MB L2 cache** and boosts higher.
- **4 E-cores (4 threads):** All 4 E-cores share a single **2 MB L2 cluster**.
- **Shared LLC:** 12 MB L3 Smart Cache connected via ring bus.

Implications for NetChronos capture and benchmarking:
1. **Avoid P-core $\leftrightarrow$ E-core cross-cluster scheduling in benchmarks:** Windows Thread Director or the Linux scheduler can place the capture thread on a P-core and the writer thread on an E-core (or migrate threads mid-run). Crossing between a P-core's private L2 and the E-core cluster's shared L2 traverses the ring interconnect with higher variance and asymmetric IPC/clocks, causing bursty queue buildup and noisy Criterion medians.
2. **Avoid SMT sibling co-scheduling for busy loops:** Pinning Producer and Consumer to two Hyper-Threads of the *same* physical P-core causes execution-port and L1d contention (and artificially hides cross-core latency in benchmarks). Pin Producer and Consumer to **two distinct physical P-cores** (e.g., via `core_affinity` or `taskset` in WSL2—though note WSL2 exposes virtualized vCPUs mapped by Hyper-V, so native Windows pinning vs WSL2 should both be benchmarked and reported separately).

---

## C. Erik Rigtorp's Cached Indices, Power-of-Two Masking & Wraparound Math

### C.1 Rigtorp's `SPSCQueue` Cached Head/Tail Optimization

In a naive SPSC ring (including [`about.md`'s sketch](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L313-L326)), **every** `try_push` executes `self.tail.load(Acquire)` and **every** `try_pop` executes `self.head.load(Acquire)`. Whenever the other core recently updated its cursor, that `load(Acquire)` incurs a cache miss / coherency snoop across cores even when the ring has thousands of free slots or ready packets.

Erik Rigtorp's `SPSCQueue` eliminates cross-core loads on the fast path by keeping a **non-atomic local cache** of the remote cursor inside each endpoint (`Producer` and `Consumer` own their local fields exclusively via `&mut self`):

```text
Producer owns:                         Consumer owns:
  - local_head: usize  (plain int!)      - local_tail: usize  (plain int!)
  - cached_tail: usize (stale shadow)    - cached_head: usize (stale shadow)
  - writes inner.head (Release)          - writes inner.tail (Release)
  - reads inner.tail (Acquire) ONLY      - reads inner.head (Acquire) ONLY
    when local_head - cached_tail == cap   when local_tail == cached_head
```

How it works:
1. **Producer fast path:** `if self.local_head.wrapping_sub(self.cached_tail) == self.cap` is false $\implies$ space is guaranteed free (`cached_tail` can only lag *behind* true `tail`, never ahead). Zero atomic loads! Producer writes slot, increments `local_head`, and stores `inner.head.store(new_head, Release)` (or stores once per batch).
2. **Producer slow path:** Only when `local_head.wrapping_sub(cached_tail) == cap` (cache says full), reload `self.cached_tail = self.inner.tail.load(Ordering::Acquire)`. If still full, drop packet and return `Err`.
3. **Consumer fast path:** `if self.local_tail == self.cached_head` is false $\implies$ unread packets are guaranteed ready (`cached_head` only lags *behind* true `head`). Zero atomic loads!
4. **Consumer slow path:** Only when `local_tail == cached_head` (cache says empty), reload `self.cached_head = self.inner.head.load(Ordering::Acquire)`.

Notice the secondary win: because `&mut self` grants exclusive ownership to `Producer` and `Consumer`, neither thread even needs `load(Relaxed)` to read its **own** cursor (`local_head` / `local_tail` live in registers or local stack/struct!).

### C.2 Power-of-Two Masking (`& (cap - 1)`)

When `cap = 2^k` and `mask = cap - 1`, mapping a monotonic cursor `idx` to a physical slot is `idx & mask` (1-cycle `AND` instruction) instead of `idx % cap` (integer `DIV` instruction, ~10–30 cycles depending on microarchitecture and bit width).

### C.3 Why Monotonic `usize` Wraparound Requires Power-of-Two Capacity

Suppose indices are stored as unbounded monotonic `usize` counters wrapping modulo $2^W$ (where $W = 64$ on x86-64, $W = 32$ on 32-bit targets) via `wrapping_add(1)` and occupancy is computed via `head.wrapping_sub(tail)`:

- **Invariance across `usize::MAX -> 0`:** Because $2^k \mid 2^W$ for all $k \le W$, modular arithmetic distributes cleanly:
  $$(x + 1) \bmod 2^W \equiv (x + 1) \pmod{2^k}$$
  Specifically, at `x = usize::MAX = 2^W - 1`, `x & (cap - 1) == cap - 1` (the very last physical slot), and `(x.wrapping_add(1)) & (cap - 1) == 0 & (cap - 1) == 0` (slot `0`). There is **zero discontinuity** when `usize` wraps around!
- **Why non-power-of-two capacity breaks monotonic `usize` wrapping:** Suppose `cap = 10` on 64-bit (`2^64 - 1 = 18446744073709551615`). Before overflow, `usize::MAX % 10 == 5`. After `wrapping_add(1)`, `0 % 10 == 0`—jumping from slot `5` straight to slot `0` and skipping/corrupting slots `6..9`! That is why non-power-of-two queues (like `rtrb`, which supports arbitrary `cap`) **cannot** let indices run up to `usize::MAX` and instead wrap cursors explicitly modulo `2 * cap` (Juho Snellman's index convention: cursors range in `0..2*cap`, distinguishing empty `head == tail` from full `head - tail == cap` without wasting a slot).
- **Capacity upper bound for monotonic `usize`:** For `head.wrapping_sub(tail) <= cap` to never alias full (`cap`) with empty (`0`), `cap` must satisfy `cap < 2^W` (and for `Box<[Slot]>`, Rust limits any single allocation to `<= isize::MAX` bytes, so for non-ZST `Slot`, `cap <= isize::MAX as usize / size_of::<Slot>()`, and for ZSTs we explicitly assert `cap <= isize::MAX as usize` and `cap >= 2` or `>= 1` power of two). Requiring `cap.is_power_of_two() && cap >= 2` (or `>= 1`) avoids all overflow edge cases (`cap = 1usize << (usize::BITS - 1)` is safe, while `mask + 1` should never be computed as `self.mask + 1` if `mask == usize::MAX`, though `isize::MAX` bounds prevent that anyway).

---

## D. Batching, Zero-Copy Claim/Publish, Backpressure & Drop Policy

### D.1 Why `try_push(T)` Copies Twice vs Zero-Copy `try_write_with` / `try_claim`

In [`about.md` Section 8](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L244-L253), the capture loop pseudocode expects zero-copy slot access (`ring.try_claim()` / `ring.publish(slot)`), whereas [Section 9's sketch](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L312) exposes `try_push(&self, v: T)`. With a 256-byte `PacketSlot`, `try_push(slot)` forces:
1. Constructing and zero-initializing/populating a 256B `PacketSlot` on the capture thread's stack,
2. Copying libpcap's packet bytes into that stack struct (`copy_from_slice`),
3. Moving (`memcpy`ing) all 256 bytes a second time into `ring.buf[head & mask]`.

Exposing a zero-copy write path writes libpcap's slice **directly once** into the ring buffer's slot memory:
- **Recommended primary API (`try_write_with`):** `pub fn try_write_with<F, R>(&mut self, f: F) -> Result<R, FullError>` where `f: FnOnce(&mut MaybeUninit<T>) -> R` (or specialized `try_push_packet(ts, wire_len, data: &[u8])`). Why closure-based beats raw `try_claim() -> WriteSlot` for Loom/panic safety:
  - Under `#[cfg(loom)]`, `loom::cell::UnsafeCell::with_mut(|ptr| ...)` tracks access *strictly inside a closure*.
  - If `f` panics before returning, `head` is never published—completely panic-safe without extra drop flags.
  - Note: for `T = PacketSlot` (`Copy`, no `Drop`), writing partial fields before a panic never leaks or causes uninit drop UB; for generic `T: Drop`, `f` initializes `MaybeUninit<T>` before returning.
- **Optional RAII API (`try_claim`):** For FFI/caller ergonomics matching `about.md` Section 8, `try_claim(&mut self) -> Option<WriteGrant<'_, T>>` can hold `&mut Producer<T>` and publish on `WriteGrant::publish(self)` (aborting harmlessly on `Drop` without advancing `head`).

### D.2 Batching (`write_chunk` / `read_chunk` / `pop_batch`)

Single-item push/pop still performs one `Release` store per item. Batching amortizes that barrier and improves instruction-cache + spatial locality:

- **Consumer batching (highest payoff for NetChronos):** In the writer thread (flow table + column block builder), draining `N` ready packets at once via `consumer.read_slices(max)` returns up to **two slices** `(&[T], &[T])` (because a contiguous logical range `tail..cached_head` can wrap past the physical end of `buf`), matching `rtrb::Consumer::read_chunk`:
  1. Single `head.load(Acquire)` refreshes `cached_head` when needed.
  2. Writer iterates `slice1.iter().chain(slice2.iter())` directly in place (zero-copy `PacketMeta` parsing straight out of the ring buffer slots!).
  3. Writer issues **one** `tail.store(new_tail, Release)` for the entire batch (e.g., 32–256 packets), slashing MESI RFO traffic and enabling tight pipelined parsing + column encoding in the writer thread.
- **Producer batching (`write_slices` / `write_chunk_uninit`):** Useful for **pcap replay** (where file reader reads a batch of records from disk/mmap and publishes 64 slots with one `Release` store). For **live libpcap capture**, publish immediately per packet (or tiny batches of 4–8 when `pcap_dispatch` delivers bursts) so live WebSocket tail latency doesn't stall behind an unsubmitted batch during low packet rates.

> **Critical Panic-Safety Rule (Lesson from `rtrb` `RUSTSEC-2026-0274`):** In `rtrb < 0.3.5` and `< 0.4.0`, `ReadChunk::commit` looped over committed items and dropped them *before* updating the consumer cursor; if an item's `Drop` panicked mid-loop, unwinding skipped the cursor update, causing `RingBuffer::drop` to double-free already-dropped elements! In `nc-ring`, **advance `tail` before running user drops** (or use a `Drop` guard on the batch commit handle, and keep `PacketSlot: Copy` with `needs_drop == false`!).

### D.3 Backpressure & Drop-on-Full Policy

NetChronos's capture invariants ([`about.md` Section 7](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L205)):
1. **Producer (Capture Thread) MUST NEVER block, sleep, or allocate.**
   - Blocking on a full ring stalls `pcap_next_ex()`, causing OS kernel `PF_RING`/AF_PACKET/Npcap buffer overflows (`kernel_drops`). Those kernel drops happen invisibly outside NetChronos's timestamp/pipeline window and blur where the bottleneck occurred.
   - Instead, `try_write_with` / `try_push` returns `Err` in $O(1)$ (< ~10 ns), the capture thread increments `dropped_ring: u64` (published periodically via relaxed atomic telemetry to `/api/status`), and immediately polls the next packet from libpcap.
2. **Consumer (Writer Thread) Idle Backoff (Preventing Laptop Thermal Throttling):**
   - Naive `while ring.try_pop().is_none() {}` pins a Raptor Lake P-core at 100% usage and turbo voltage even at 50 packets/sec, heating the Vivobook chassis and causing thermal throttling that drags down the capture core too.
   - Use a **3-tier adaptive backoff** on the consumer when `read_slices` sees empty:
     1. Brief spin (`for _ in 0..64 { std::hint::spin_loop(); ... }`) — catches microsecond-scale bursts with sub-microsecond latency (`PAUSE` instruction on x86-64).
     2. Yield (`std::thread::yield_now()` for a few rounds) — stays responsive under moderate traffic.
     3. Bounded sleep/park (`thread::park_timeout(Duration::from_micros(250..1000))` or `condvar`/wake flag) — drops CPU usage near ~0% on idle links while keeping capture-to-flush latency $\le 1\text{ ms}$ (matching NetChronos's 1 ms bucket resolution). *Do not signal `unpark()` from the producer on every packet; only wake if an `AtomicBool` indicates the consumer is actually parked!*

---

## E. Crate Comparison: `nc-ring` vs `ArrayQueue` vs `rtrb` vs `std::sync::mpsc`

| Criterion | Custom `nc-ring` (Proposed) | `rtrb` (`0.3.2` / latest `0.4.1`) | `crossbeam_queue::ArrayQueue` (`0.3.14`) | `std::sync::mpsc` (Rust `1.97.1`) |
|---|---|---|---|---|
| **Topology** | Strictly SPSC (split `Producer`/`Consumer`) | Strictly SPSC (split `Producer`/`Consumer`) | Bounded MPMC (`&self`, `Sync`) | MPSC (vendored `crossbeam-channel` since Rust 1.67) |
| **Algorithm** | Lamport/Rigtorp SPSC, power-of-two mask | Snellman SPSC (`0..2*cap` cursors, arbitrary `cap`) | Dmitry Vyukov bounded MPMC w/ per-slot atomic `stamp` | `array` (Vyukov bounded) for `sync_channel(n)`; `list` (linked blocks) for `channel()` |
| **Hot-Path CAS Loops** | **None** (single-writer atomic store/load) | **None** | **Yes** (`compare_exchange_weak` on `head`/`tail` + slot `stamp`) | **Yes** (CAS + waiter parking/waking) |
| **Obstruction / Wait-Freedom** | Wait-free per operation ($O(1)$ worst-case) | Wait-free per operation ($O(1)$ worst-case) | **Obstruction-free** (preempted producer after CAS stalls slot consumer) | Lock-free / blocking |
| **Hot-Path Heap Allocations** | **0** | **0** | **0** | **0** for `sync_channel(n)`; **allocates block nodes** for `channel()` |
| **Per-Slot Metadata Overhead** | **0 bytes** | **0 bytes** | **`size_of::<usize>()`** (8B atomic stamp per slot) | Slot stamp + channel waiter overhead |
| **Cache Padding** | **128B** (`CachePadded` on `x86_64`/`aarch64`) | **128B** (`crossbeam_utils::CachePadded`) | **128B** (`CachePadded` on `head`/`tail`, slots adjacent) | `CachePadded` on channel internals |
| **Cached Remote Indices** | **Yes** (`local_head`/`cached_tail`) | **Yes** (`Cell<usize>` cached indices) | **No** (always touches shared `head`/`tail` + slot `stamp`) | **No** |
| **Zero-Copy & Batch Slices** | **Yes** (`try_write_with`, `read_slices`) | **Yes** (`write_chunk_uninit`, `read_chunk`) | **No** (by-value `push`/`pop` only) | **No** (`send`/`recv` by value only) |
| **Known Caveats** | Must write & verify ourselves (`loom` + Miri) | `0.3.2` had `RUSTSEC-2026-0274` double-free on panicking `Drop` in `ReadChunk::commit` (fixed in `0.3.5`/`0.4.0`) | Overkill synchronization tax for 1-to-1 pipeline | Unbounded flavor leaks latency to allocator; bounded flavor slower than SPSC |
| **NetChronos Fit** | **Primary Choice** (core artifact + benchmarks) | **Baseline Benchmark Competitor** | Benchmark comparison only | Anti-pattern comparison only |

**Key Insight:** Even if `rtrb 0.4.1` already exists as an excellent SPSC crate, [`about.md` Section 3](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L87) and [Section 25](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L905-L910) explicitly require building the ring buffer yourself and verifying it with `loom` and `Miri`. Using `rtrb` `0.4.1` and `ArrayQueue` `0.3.14` as Criterion **benchmark baselines** proves `nc-ring` achieves parity with `rtrb` and cleanly beats `ArrayQueue` / `mpsc::sync_channel`.

---

## F. Fixed-Size Packet Slots vs Variable-Length Bip-Buffer

### F.1 Checking `about.md`'s Snaplen & Slot Arithmetic (Bug Found!)

Look closely at [`about.md` Section 8 (line 222)](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222) and [Section 9 (line 269)](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L269):
> *"snaplen: 96 to 128 bytes is enough for headers (Ethernet 14 + IPv4 up to 60 + TCP up to 60). Use 128."*  
> *"Fixed-size slots (for example 192 bytes: metadata plus 128 snaplen bytes) so nothing allocates."*

Check the math:
$$\text{Eth (14)} + \text{VLAN (4)} + \text{Max IPv4 (60)} + \text{Max TCP (60)} = \mathbf{138\text{ bytes}} > 128\text{ bytes}$$
And for **DNS** (required in [Section 10](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L364)):
$$\text{Eth (14)} + \text{IPv4 (20)} + \text{UDP (8)} + \text{DNS Header (12)} + \text{QNAME (}\sim\text{40–80B)} \approx \mathbf{94\text{–}134+\text{ bytes}}$$

Furthermore, look at **192-byte slots** under Intel's 128-byte spatial prefetcher:
- `192 = 3 × 64` bytes (an **odd** multiple of 64B!).
- Slot 0 occupies bytes `[0..192)` and Slot 1 occupies `[192..384)`. The 128-byte aligned sector `[128..256)` **spans the tail of Slot 0 AND the head of Slot 1**—creating cross-slot spatial prefetcher false sharing when the consumer reads Slot 0 while the producer writes Slot 1!

### F.2 Fixed-Size Slot vs Variable-Length Bip-Buffer (`bbqueue::framed`-style)

| Dimension | Fixed `256B` Slot (`16B` meta + `240B` data) | Fixed `192B` Slot (`16B` meta + `176B` data) | Variable-Length Bip-Buffer (`bbqueue::framed`) |
|---|---|---|---|
| **Slot Alignment** | `256B = 4 × 64B = 2 × 128B` (zero 128B sector sharing between adjacent slots!) | `192B = 3 × 64B` (adjacent slots overlap in 128B prefetcher pairs) | Variable boundaries (slots share 64B/128B lines between back-to-back packets!) |
| **Header Coverage** | Covers Eth(14)+VLAN(4)+MaxIP(60)+MaxTCP(60) + **102B DNS QNAME** (`240B` cap) | Covers 138B headers + 38B DNS; tight if DNS QNAME > 38B | Exact packet length + ~4B frame length header |
| **Memory at 65,536 Capacity** | `16 MiB` (`4 MiB` at 16,384 slots) | `12 MiB` | Depends on byte budget; packs 64B ACKs tightly (~2.5× more small packets per MiB) |
| **Wraparound Fragmentation** | **None.** Every slot is $O(1)$ identical. | **None.** | **Tail-wrap fragmentation:** a large packet at buffer end forces an artificial wrap, wasting tail space and causing unexpected drops under bursty sizes |
| **`nc-ring` Complexity** | Low (~250 LOC, generic `Ring<T>`, trivial `loom` proof) | Low | High (dual-region watermark `write`, `reserve`, `inverted` states, complex `loom` model) |
| **Zero-Copy Parser Fit** | `PacketSlot` gives `&slot.data[..slot.cap_len as usize]` directly | Same | `GrantR` gives exact `&[u8]` frame |

**Recommendation:** Use **fixed-size `PacketSlot`** sized to **`256` bytes** (`16B` metadata + `240B` capture buffer, `#[repr(C, align(64))]`) with `snaplen = 240` (or `192` if L3 cache footprint matters more than 128B prefetcher slot boundary alignment—measure 192B vs 256B in Criterion!). A `16,384`-slot ring is only **`4 MiB`** (fits inside the i5-13420H's **12 MB L3 cache**!), and `65,536` slots is **`16 MiB`**. A bip-buffer is strictly unnecessary for header-only capture and adds severe `loom`/Miri verification complexity for negligible RAM savings.

---

## G. Classic Lock-Free Ring Buffer Bugs (Failure Catalog)

1. **Torn Reads / Torn Writes:** Reading `buf[i]` without an `Acquire` load observing the producer's `Release` store on `head` lets the consumer observe half-written struct fields (e.g., new `ts_ns` paired with old packet bytes from the previous lap).
2. **Missing Fences / `Relaxed` Ordering:** Covered in Section A.3—passes on x86-64 TSO hardware in debug/release tests, fails catastrophically on ARM64 or under compiler optimizations.
3. **Incorrect `Drop` of Unconsumed or Already-Consumed Items (`Ring::drop`):**
   - *Bug A (Memory Leak):* Wrapping elements in `MaybeUninit<T>` without implementing `Drop` for `RingInner<T>` leaks every unpopped `T` left in `tail..head` when the ring shuts down.
   - *Bug B (Double-Free):* Dropping all `0..cap` slots in `RingInner::drop` instead of only `tail..head` calls `T::drop` on already-popped or never-initialized slots (`MaybeUninit` garbage $\rightarrow$ instant UB).
   - *Bug C (Panic-induced Double-Free):* Dropping items in a loop before advancing `tail`; if `T::drop` panics mid-loop, a subsequent drop re-drops already-freed items (`RUSTSEC-2026-0274`).
4. **`UnsafeCell` Aliasing UB (Stacked / Tree Borrows):**
   - Forming `&mut [MaybeUninit<T>]` over the whole array while the other thread holds `&` or `&mut` to another element violates Rust's aliasing invariants immediately in Miri!
   - Even forming `&mut Box<[UnsafeCell<...>]>` after splitting `Producer`/`Consumer` causes `Box`'s unique `noalias` tag to invalidate raw pointers derived earlier!
   - *Fix:* Store the buffer as a raw `NonNull<UnsafeCell<MaybeUninit<T>>>` (allocated via `Box::into_raw` on creation, reconstructed via `Box::from_raw(slice_from_raw_parts_mut(...))` **only** inside `RingInner::drop`), and obtain slot pointers exclusively via `buf_ptr.add(idx)` + `UnsafeCell::get()`. Only ever form `&mut T` or `&T` to the **single slot** inside the thread that currently owns that slot by the `head`/`tail` state machine.
5. **`MaybeUninit::assume_init_read()` vs `assume_init_drop()` / `ptr::read` Double-Drop:**
   - `assume_init_read()` performs a bitwise copy out (`ptr::read`) and moves ownership of `T` to the caller. The slot still holds the old bit pattern, so the ring buffer must logically treat that slot as **uninitialized** immediately (by advancing `tail`) and **must never** call `assume_init_drop()` on it later.
   - Conversely, `assume_init_drop()` runs `T::drop` in place without returning `T` (used only in `RingInner::drop` or bulk `clear`). Calling `assume_init_read()` followed by `assume_init_drop()` double-frees owned heap fields (`String`, `Vec`).
6. **The ABA Problem:**
   - In lock-free MPMC structures using pointer/index CAS (`CAS(head, A, B)`), a thread reading `A`, getting preempted, and returning after `head` wrapped `A -> B -> A` succeeds its CAS erroneously.
   - SPSC with **monotonic `usize` counters** completely avoids ABA: (a) there is no CAS loop, and (b) `head` and `tail` advance monotonically through `2^64` states rather than `0..cap` before wrapping, while single-writer ownership guarantees no concurrent thread can advance the same index behind the owner's back.

---

## H. Red-Teaming `about.md` Section 9's `Ring<T>` Sketch (Lines 278–335)

Inspecting [`about.md` lines 278–335](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L278-L335) line by line reveals **7 distinct engineering issues**:

| # | Location in `about.md` | Exact Defect | Consequence | Fix in `nc-ring` |
|---|---|---|---|---|
| 1 | Lines 287–334 (`struct Ring<T>`) | **Missing `impl<T> Drop for Ring<T>`** | Unpopped `T` items in `tail..head` leak silently when `Arc<Ring<T>>` drops (noted only in prose on line 337). | Implement `Drop` on `RingInner<T>` walking `tail..head` with `assume_init_drop()` (short-circuiting if `!needs_drop::<T>()`), advancing `tail` before each drop. |
| 2 | Lines 294, 312, 324 (`unsafe impl Sync`, `&self` methods) | **Safe-Rust Data Race UB** | `Ring::with_capacity_pow2` returns `Arc<Ring<T>>`, and `try_push(&self)` / `try_pop(&self)` are `pub` methods taking `&self`. Two threads calling `try_push` (or two calling `try_pop`) compile in **100% safe Rust** and trigger simultaneous non-atomic writes to `buf[idx]` and lost `head`/`tail` stores! Line 294's `unsafe impl Sync` is **unsound**. | Keep `RingInner<T>` private (`pub(crate)`), expose split `Producer<T>` and `Consumer<T>` handles (`Send`, `!Sync`, `!Clone`) whose push/pop methods require `&mut self`. |
| 3 | Lines 298, 315 (`cap`, `self.mask + 1`) | **Capacity edge cases & `mask + 1`** | `cap == 0` panics inside `assert!(cap.is_power_of_two())` (fine, should return `Result` or clean panic message); `cap == 1` has `mask == 0`, works, though useless. Computing `self.mask + 1` in `try_push` fails/overflows if `mask == usize::MAX` (would only occur if `cap == 0` underflowed `cap - 1`, prevented by assert, or `cap == 2^64` which is impossible). Worse, `cap * size_of::<T>() > isize::MAX` panics inside `Vec` without a clear invariant check. | Store `cap: usize` and `mask: usize` (`cap - 1`) cleanly, enforce `cap.is_power_of_two() && cap >= 2` (or `>= 1`) and `cap <= isize::MAX / size_of::<Slot>()` (for non-ZST). |
| 4 | Line 312 (`try_push(&self, v: T)`) | **By-value double `memcpy`** | Moves a 192B–256B `T` by value onto the stack and into the buffer, contradicting Section 8's `try_claim()` / `publish()` zero-copy flow. | Add `try_write_with` (zero-copy direct init into `MaybeUninit<T>`) + `read_slices` (consumer batch drain directly from ring slots). |
| 5 | Lines 314, 326 (`load(Acquire)` on every call) | **Missing Rigtorp cached indices** | Re-reads remote atomic `tail`/`head` on *every* packet, forcing cross-core cache coherency traffic even when the queue is half full/empty. | Store `local_head`/`cached_tail` in `Producer<T>` and `local_tail`/`cached_head` in `Consumer<T>`. |
| 6 | Lines 284–292 (`#[repr(align(64))]`) | **64B padding & `buf`/`mask` sharing** | 64B alignment allows Intel L2 spatial prefetcher (128B pairs on i5-13420H) to couple `head` with `tail` (or `buf`/`mask` with `head`), and breaks Apple Silicon 128B cache lines. | Use `#[repr(C)]` with `128`-byte `CachePadded` wrapping `buf_meta`, `head`, and `tail` separately. |
| 7 | Lines 318, 330 (`self.buf[head & self.mask]`) | **Bounds checks & `Box<[T]>` provenance** | Slice indexing `self.buf[...]` emits a bounds-check branch if LLVM cannot prove `head & mask < buf.len()` across struct fields; also holding `Box<[UnsafeCell<...>]>` keeps slice metadata in `Ring` rather than clean `NonNull` raw pointer arithmetic. | Store `ptr: NonNull<UnsafeCell<MaybeUninit<T>>>` + `cap: usize` + `mask: usize`; index via `ptr.add(idx & mask)` (guaranteed in-bounds by invariant). |

---

## I. How `loom` (`0.7.2`) & `Miri` Work and Exact Model-Checking Limits

### I.1 `loom` (`0.7.2`) Internals & Limits

`loom` replaces Rust's concurrency primitives behind `#[cfg(loom)]` (`loom::sync::atomic::*`, `loom::sync::Arc`, `loom::thread`, and **`loom::cell::UnsafeCell`**) and runs a deterministic scheduler using **Dynamic Partial-Order Reduction (DPOR)** under the C11 memory model:
- Instead of executing once with OS threads, `loom` branches at every atomic operation and `loom::cell::UnsafeCell` access, systematically exploring thread interleavings and allowing `Acquire`/`Relaxed` atomic loads to observe stale stores permitted by the C11 happens-before graph.
- **`loom::cell::UnsafeCell` requirement:** Standard `std::cell::UnsafeCell::get()` returns an untracked `*mut T`. Under `loom`, you **must** wrap slot access in a shim using `loom::cell::UnsafeCell::with(|ptr| ...)` and `with_mut(|ptr| ...)` so Loom records read/write vector clocks on the non-atomic payload memory! If you skip `loom::cell::UnsafeCell`, Loom will **not** catch payload data races when `Acquire`/`Release` is missing!
- **Exact Model-Checking Limits (State-Space Explosion):**
  - Permutation count grows exponentially with the number of threads, atomic operations per thread, and context switches (`preemptions`).
  - **Capacity limit:** Under `loom`, keep ring capacity at **`2` or `4`** and push/pop **`3` to `6` items**—just enough to exercise empty, full, wraparound (`cap -> 0`), and concurrent fill/drain overlap. Pushing 100 items in Loom explodes past millions of permutations.
  - **`loom::model::Builder` controls:**
    - `max_threads`: keep to `2` (1 producer + 1 consumer; max `MAX_THREADS` in Loom is small).
    - `max_branches` (`LOOM_MAX_BRANCHES`, default `1000`): panics if a single trace exceeds branch budget (guards against spinning forever in `while try_pop().is_none()`! **Never spin unboundedly in a `loom` test**—use bounded retries or `loom::thread::yield_now()`!).
    - `preemption_bound` (`LOOM_MAX_PREEMPTIONS`, default `None`): bounded-context-switching; `Some(2)` or `Some(3)` catches nearly all ordering bugs when full exhaustive search (`None`) takes minutes.
    - `max_permutations` (`LOOM_MAX_PERMUTATIONS`, default `None`): caps total explored traces.
- **What `loom` does NOT check:** Pointer provenance (`Stacked Borrows` / `Tree Borrows`), real `Box::into_raw` / `Box::from_raw` memory leaks (unless combined with custom drop counters), or CPU cache-line alignment.

### I.2 `Miri` Internals & Limits

`Miri` interprets Rust MIR directly against a strict operational abstract machine:
- **What it checks:** Uninitialized memory reads (`MaybeUninit` misuse), out-of-bounds pointer arithmetic, use-after-free, double-free, memory leaks (checked on exit), **pointer aliasing/provenance** (**Stacked Borrows** by default, or **Tree Borrows** via `MIRIFLAGS="-Zmiri-tree-borrows"`), vector-clock **data races**, and basic C++11 **weak memory emulation** (store-buffer modeling that can return stale values on `Relaxed` atomics; toggled via `-Zmiri-disable-weak-memory-emulation`).
- **Exact Limits:**
  - **Single concrete schedule per RNG seed:** By default, Miri runs with seed `0` and a pseudo-random preemptive scheduler (`-Zmiri-preemption-rate`). It does **not** exhaustively search all thread interleavings.
  - **Mitigation:** Run `-Zmiri-many-seeds=0..32` (default `0..64` if no range given) in parallel to fuzz thread schedules and weak-memory outcomes, and isolate failing schedules with `-Zmiri-seed=<n>`.
  - **Speed:** Miri interpretation is ~100x–1000x slower than native code; keep Miri stress tests around `1,000–10,000` items rather than 100M items.

### I.3 Why NetChronos Needs Both

| Bug Class | Caught by `loom`? | Caught by `Miri`? | Caught by 100M Stress Test (x86-64)? |
|---|---|---|---|
| Missing `Acquire`/`Release` (`Relaxed` payload race) | **Yes (100% deterministic)** | Sometimes (if weak-memory seed hits it) | **Often missed on x86-64 TSO!** |
| `Box` / `UnsafeCell` aliasing UB (`Stacked`/`Tree Borrows`) | No | **Yes (100% deterministic)** | No |
| Uninit `MaybeUninit` read / double-drop / leak in `Drop` | Only if checked via counter | **Yes (leak & uninit checks)** | Only via sanitizer/Drop counter |
| Wraparound logic / off-by-one over millions of laps | Small-cap only (`cap=2..4`) | Medium (`10k` ops) | **Yes (100M+ ops, fast)** |

---

## J. Production `nc-ring` Reference Design & API Specification

Design principles for `crates/nc-ring`:
1. **Zero runtime dependencies:** Uses a 12-line `CachePadded<T>` (`#[repr(align(128))]` on `x86_64`/`aarch64`/`powerpc64`), `NonNull`, `MaybeUninit`, and a thin `sync` shim toggling `std` vs `loom` under `#[cfg(loom)]`.
2. **Type-level SPSC enforcement:** `ring::channel::<T>(cap) -> (Producer<T>, Consumer<T>)`. Both are `Send`, **`!Sync`**, and **`!Clone`** (achieved via `PhantomData<*mut ()>` or raw `NonNull` fields without implementing `Sync` or `Clone`).
3. **Rigtorp cached indices + monotonic `usize` power-of-two arithmetic:** Zero cross-core atomic loads on the fast path; zero integer division.
4. **Zero-copy write (`try_write_with`) + batch read (`read_slices`)** alongside ergonomic `try_push` / `try_pop` (and optional `try_claim` / `WriteGrant`).
5. **Panic-safe `Drop`:** `RingInner::drop` checks `if !mem::needs_drop::<T>() { return; }`, then advances `tail` **before** calling `assume_init_drop()` on each live slot.
6. **Packet slot (`nc_ring::PacketSlot`):** `#[repr(C, align(64))]` (`256` bytes: `16B` header + `240B` payload buffer, `Copy`, `needs_drop == false`), eliminating adjacent-slot 128B prefetcher false sharing and covering Ethernet+VLAN+max IPv4+max TCP+DNS headers.

---

## K. Implementation Spikes (Ready-to-Execute Reference Code)

> **Note:** Per domain constraints, no crates were compiled or executed during this research phase; the code below is ready to drop into `crates/nc-ring` and execute using the verification commands in Section 5.1.

### Spike 1: Core `nc-ring` Implementation (`crates/nc-ring/src/lib.rs` + `sync.rs`)

```rust
// crates/nc-ring/src/sync.rs
#[cfg(loom)]
pub(crate) use loom::{
    cell::UnsafeCell,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

#[cfg(not(loom))]
pub(crate) use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[cfg(not(loom))]
#[repr(transparent)]
pub(crate) struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> UnsafeCell<T> {
    #[inline(always)]
    pub(crate) fn new(value: T) -> Self {
        Self(std::cell::UnsafeCell::new(value))
    }

    #[inline(always)]
    pub(crate) fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }

    #[inline(always)]
    pub(crate) fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}
```

```rust
// crates/nc-ring/src/lib.rs
mod sync;

use std::marker::PhantomData;
use std::mem::{self, MaybeUninit};
use std::ptr::NonNull;
use std::slice;
use sync::{Arc, AtomicUsize, Ordering, UnsafeCell};

#[cfg_attr(
    any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64"),
    repr(align(128))
)]
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "powerpc64")),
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
    head: CachePadded<AtomicUsize>, // Producer-owned write cursor
    tail: CachePadded<AtomicUsize>, // Consumer-owned read cursor
}

// Sound: Producer (&mut self) only writes `head` and slots in [head..tail+cap);
// Consumer (&mut self) only writes `tail` and slots in [tail..head). Neither is Sync or Clone.
unsafe impl<T: Send> Send for RingInner<T> {}
unsafe impl<T: Send> Sync for RingInner<T> {}

impl<T> Drop for RingInner<T> {
    fn drop(&mut self) {
        // RAII guard ensures the backing Box slice is freed even if a `T::drop` unwinds.
        struct FreeSlice<T>(*mut UnsafeCell<MaybeUninit<T>>, usize);
        impl<T> Drop for FreeSlice<T> {
            fn drop(&mut self) {
                unsafe {
                    drop(Box::from_raw(slice::from_raw_parts_mut(self.0, self.1)));
                }
            }
        }
        let _free = FreeSlice(self.meta.0.ptr.as_ptr(), self.meta.0.cap);

        if mem::needs_drop::<T>() {
            let head = self.head.0.load(Ordering::Relaxed);
            let mut tail = self.tail.0.load(Ordering::Relaxed);
            let mask = self.meta.0.mask;
            while tail != head {
                let idx = tail & mask;
                // Advance cursor before drop so a panicking destructor cannot trigger double-drop.
                tail = tail.wrapping_add(1);
                self.tail.0.store(tail, Ordering::Relaxed);
                unsafe {
                    (*self.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| {
                        (*slot).assume_init_drop();
                    });
                }
            }
        }
    }
}

pub struct Producer<T> {
    inner: Arc<RingInner<T>>,
    local_head: usize,
    cached_tail: usize,
    cap: usize,
    mask: usize,
    _not_sync: PhantomData<*mut T>,
}

pub struct Consumer<T> {
    inner: Arc<RingInner<T>>,
    local_tail: usize,
    cached_head: usize,
    mask: usize,
    _not_sync: PhantomData<*mut T>,
}

// Producer and Consumer can each be moved to one worker thread (`Send`),
// but cannot be shared (`!Sync` due to `*mut T`) or duplicated (`!Clone`).
unsafe impl<T: Send> Send for Producer<T> {}
unsafe impl<T: Send> Send for Consumer<T> {}

pub fn channel<T>(cap: usize) -> (Producer<T>, Consumer<T>) {
    assert!(cap.is_power_of_two() && cap >= 2, "capacity must be a power of two >= 2");
    if mem::size_of::<T>() > 0 {
        assert!(
            cap <= (isize::MAX as usize) / mem::size_of::<UnsafeCell<MaybeUninit<T>>>(),
            "capacity overflows allocation limit"
        );
    }

    let boxed: Box<[UnsafeCell<MaybeUninit<T>>]> = (0..cap)
        .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let ptr = NonNull::new(Box::into_raw(boxed) as *mut UnsafeCell<MaybeUninit<T>>)
        .expect("Box allocation is non-null");

    let inner = Arc::new(RingInner {
        meta: CachePadded(BufMeta { ptr, cap, mask: cap - 1 }),
        head: CachePadded(AtomicUsize::new(0)),
        tail: CachePadded(AtomicUsize::new(0)),
    });

    (
        Producer {
            inner: Arc::clone(&inner),
            local_head: 0,
            cached_tail: 0,
            cap,
            mask: cap - 1,
            _not_sync: PhantomData,
        },
        Consumer {
            inner,
            local_tail: 0,
            cached_head: 0,
            mask: cap - 1,
            _not_sync: PhantomData,
        },
    )
}

impl<T> Producer<T> {
    /// Zero-copy write into the next slot. Returns `Err(())` if full.
    #[inline]
    pub fn try_write_with<F, R>(&mut self, f: F) -> Result<R, ()>
    where
        F: FnOnce(&mut MaybeUninit<T>) -> R,
    {
        if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
            self.cached_tail = self.inner.tail.0.load(Ordering::Acquire);
            if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
                return Err(());
            }
        }
        let idx = self.local_head & self.mask;
        let ret = unsafe {
            (*self.inner.meta.0.ptr.as_ptr().add(idx)).with_mut(|slot| f(&mut *slot))
        };
        let next = self.local_head.wrapping_add(1);
        self.local_head = next;
        self.inner.head.0.store(next, Ordering::Release);
        Ok(ret)
    }

    #[inline]
    pub fn try_push(&mut self, value: T) -> Result<(), T> {
        if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
            self.cached_tail = self.inner.tail.0.load(Ordering::Acquire);
            if self.local_head.wrapping_sub(self.cached_tail) == self.cap {
                return Err(value);
            }
        }
        let idx = self.local_head & self.mask;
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
}

impl<T> Consumer<T> {
    #[inline]
    pub fn try_pop(&mut self) -> Option<T> {
        if self.local_tail == self.cached_head {
            self.cached_head = self.inner.head.0.load(Ordering::Acquire);
            if self.local_tail == self.cached_head {
                return None;
            }
        }
        let idx = self.local_tail & self.mask;
        let value = unsafe {
            (*self.inner.meta.0.ptr.as_ptr().add(idx)).with(|slot| (*slot).assume_init_read())
        };
        let next = self.local_tail.wrapping_add(1);
        self.local_tail = next;
        self.inner.tail.0.store(next, Ordering::Release);
        Some(value)
    }

    /// Drain up to `max` items into a closure without copying (`Copy` or `&T` batch processing).
    /// Note: gated to `#[cfg(not(loom))]` if exposing raw slices directly; under `loom`, use `try_pop`.
    #[cfg(not(loom))]
    #[inline]
    pub fn drain_batch<F>(&mut self, max: usize, mut visitor: F) -> usize
    where
        F: FnMut(&T),
    {
        let mut avail = self.cached_head.wrapping_sub(self.local_tail);
        if avail == 0 {
            self.cached_head = self.inner.head.0.load(Ordering::Acquire);
            avail = self.cached_head.wrapping_sub(self.local_tail);
            if avail == 0 {
                return 0;
            }
        }
        let n = avail.min(max);
        let start = self.local_tail & self.mask;
        let first_len = n.min(self.inner.meta.0.cap - start);
        let second_len = n - first_len;

        // Advance `tail` in a guard so even a panic in `visitor` or `Drop` won't double-drop!
        struct CommitGuard<'a, T> {
            consumer: &'a mut Consumer<T>,
            new_tail: usize,
            first_start: usize,
            first_len: usize,
            second_len: usize,
        }
        impl<T> Drop for CommitGuard<'_, T> {
            fn drop(&mut self) {
                if mem::needs_drop::<T>() {
                    struct AdvanceTail<'a, T> {
                        consumer: &'a mut Consumer<T>,
                        next_tail: usize,
                    }
                    impl<T> Drop for AdvanceTail<'_, T> {
                        fn drop(&mut self) {
                            self.consumer.local_tail = self.next_tail;
                            self.consumer.inner.tail.0.store(self.next_tail, Ordering::Release);
                        }
                    }

                    let base = self.consumer.inner.meta.0.ptr.as_ptr();
                    let mut cur = self.consumer.local_tail;
                    for i in 0..self.first_len {
                        cur = cur.wrapping_add(1);
                        let _adv = AdvanceTail { consumer: &mut *self.consumer, next_tail: cur };
                        unsafe {
                            (*base.add(self.first_start + i)).with_mut(|s| (*s).assume_init_drop());
                        }
                        // `_adv` drops here (even on unwind): tail advances ONLY after drop completes.
                    }
                    for i in 0..self.second_len {
                        cur = cur.wrapping_add(1);
                        let _adv = AdvanceTail { consumer: &mut *self.consumer, next_tail: cur };
                        unsafe {
                            (*base.add(i)).with_mut(|s| (*s).assume_init_drop());
                        }
                    }
                } else {
                    self.consumer.local_tail = self.new_tail;
                    self.consumer.inner.tail.0.store(self.new_tail, Ordering::Release);
                }
            }
        }

        let base = self.inner.meta.0.ptr.as_ptr();
        let _guard = CommitGuard {
            new_tail: self.local_tail.wrapping_add(n),
            first_start: start,
            first_len,
            second_len,
            consumer: self,
        };
        for i in 0..first_len {
            unsafe {
                (*base.add(start + i)).with(|s| visitor((*s).assume_init_ref()));
            }
        }
        for i in 0..second_len {
            unsafe {
                (*base.add(i)).with(|s| visitor((*s).assume_init_ref()));
            }
        }
        n
    }
}
```

### Spike 2: Intentionally Broken `Relaxed` Test Under `loom` (`0.7.2`)

This spike demonstrates why x86-64 hardware hides `Relaxed` bugs while `loom` catches them deterministically in milliseconds:

```rust
// crates/nc-ring/tests/loom_ordering.rs
// Run with: RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release --test loom_ordering
#[cfg(loom)]
mod tests {
    use loom::cell::UnsafeCell;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::sync::Arc;
    use loom::thread;
    use std::mem::MaybeUninit;

    struct BrokenRelaxedRing {
        buf: [UnsafeCell<MaybeUninit<usize>>; 2],
        head: AtomicUsize,
        tail: AtomicUsize,
    }

    #[test]
    fn broken_relaxed_caught_by_loom() {
        // Expected: PANICS inside loom!
        // On x86-64 without loom, this loop almost always succeeds because TSO
        // forbids hardware StoreStore and LoadLoad reordering.
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);

        builder.check(|| {
            let ring = Arc::new(BrokenRelaxedRing {
                buf: [
                    UnsafeCell::new(MaybeUninit::uninit()),
                    UnsafeCell::new(MaybeUninit::uninit()),
                ],
                head: AtomicUsize::new(0),
                tail: AtomicUsize::new(0),
            });
            let r_prod = Arc::clone(&ring);

            let prod = thread::spawn(move || {
                // BUG: Relaxed store to `head` allows `head` visibility before slot write!
                r_prod.buf[0].with_mut(|p| unsafe { (*p).write(42) });
                r_prod.head.store(1, Ordering::Relaxed);
            });

            // Consumer polls boundedly (never spin infinitely in loom!)
            for _ in 0..3 {
                if ring.head.load(Ordering::Relaxed) == 1 {
                    let v = ring.buf[0].with(|p| unsafe { (*p).assume_init_read() });
                    assert_eq!(v, 42);
                    break;
                }
                thread::yield_now();
            }
            prod.join().unwrap();
        });
    }
}
```

*Expected `loom` failure:* Loom panics immediately with a concurrent write/read race violation inside `UnsafeCell::with` (or observes uninitialized `0` / `MaybeUninit` mismatch), proving that `head.store(..., Release)` + `head.load(Acquire)` are mandatory even though `i5-13420H` executes `MOV` for both!

### Spike 3: Two-Thread Throughput & Push-to-Pop Latency Benchmark (`benches/ring_bench.rs`)

Measures **two metrics** required by [`about.md` Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L819):
1. **Sustained one-way throughput (items/sec)** using 256-byte `PacketSlot` payloads (comparing `nc-ring`, `rtrb`, `crossbeam_queue::ArrayQueue`, `mpsc::sync_channel`).
2. **Ping-pong RTT/2 push-to-pop latency (ns)** using two `nc-ring`s (`A -> B` and `B -> A`) pinned to distinct physical P-cores via `core_affinity`:

```rust
// crates/nc-ring/benches/ring_bench.rs (snippet for standalone or Criterion integration)
use std::hint::black_box;
use std::time::Instant;

#[repr(C, align(64))]
#[derive(Copy, Clone)]
pub struct BenchSlot {
    pub ts_ns: u64,
    pub wire_len: u32,
    pub cap_len: u16,
    pub flags: u16,
    pub payload: [u8; 240],
}

pub fn bench_spsc_throughput(count: usize, cap: usize) -> f64 {
    let (mut tx, mut rx) = nc_ring::channel::<BenchSlot>(cap);
    let slot = BenchSlot { ts_ns: 1, wire_len: 128, cap_len: 128, flags: 0, payload: [0xAB; 240] };

    let start = Instant::now();
    let prod = std::thread::spawn(move || {
        for i in 0..count {
            let mut s = slot;
            s.ts_ns = i as u64;
            while tx.try_write_with(|dst| { dst.write(s); }).is_err() {
                std::hint::spin_loop();
            }
        }
    });
    let cons = std::thread::spawn(move || {
        let mut received = 0usize;
        let mut expected = 0u64;
        while received < count {
            let drained = rx.drain_batch(64, |item| {
                assert_eq!(item.ts_ns, expected);
                expected += 1;
                black_box(item.payload[0]);
            });
            received += drained;
            if drained == 0 {
                std::hint::spin_loop();
            }
        }
    });
    prod.join().unwrap();
    cons.join().unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    (count as f64) / elapsed
}

pub fn bench_ping_pong_latency_ns(iters: usize) -> f64 {
    const WARMUP: usize = 10_000;
    let (mut tx1, mut rx1) = nc_ring::channel::<u64>(64);
    let (mut tx2, mut rx2) = nc_ring::channel::<u64>(64);

    let pong = std::thread::spawn(move || {
        for _ in 0..(iters + WARMUP) {
            let v = loop {
                if let Some(x) = rx1.try_pop() { break x; }
                std::hint::spin_loop();
            };
            while tx2.try_push(v).is_err() { std::hint::spin_loop(); }
        }
    });

    for i in 0..WARMUP as u64 {
        while tx1.try_push(i).is_err() { std::hint::spin_loop(); }
        while rx2.try_pop().is_none() { std::hint::spin_loop(); }
    }
    let t0 = Instant::now();
    for i in 0..iters as u64 {
        while tx1.try_push(i).is_err() { std::hint::spin_loop(); }
        while rx2.try_pop().is_none() { std::hint::spin_loop(); }
    }
    let dt = t0.elapsed().as_nanos() as f64;
    pong.join().unwrap();
    dt / (2.0 * iters as f64) // One-way push-to-pop average latency (ns)
}
```
*(In the Criterion harness, pin both threads to distinct physical P-cores via `core_affinity` and compare against unpinned OS scheduling.)*

### Spike 4: Miri `Drop`, Leak & Aliasing Verification Test

```rust
// crates/nc-ring/tests/miri_drop.rs
// Run with: MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-many-seeds=0..32" cargo +nightly miri test -p nc-ring
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct DropTracker {
    id: usize,
    drops: Arc<AtomicUsize>,
    _heap: Box<[u8; 32]>,
}

impl Drop for DropTracker {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn miri_partial_drain_and_drop_no_leak_or_double_free() {
    let drops = Arc::new(AtomicUsize::new(0));
    {
        let (mut tx, mut rx) = nc_ring::channel::<DropTracker>(4);
        // Push 10 items through capacity 4 (forces multiple wraparounds)
        for i in 0..8 {
            tx.try_push(DropTracker { id: i, drops: drops.clone(), _heap: Box::new([i as u8; 32]) }).unwrap();
            let popped = rx.try_pop().unwrap();
            assert_eq!(popped.id, i);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 8);

        // Leave 3 items unconsumed inside the ring when Producer & Consumer drop
        for i in 8..11 {
            tx.try_push(DropTracker { id: i, drops: drops.clone(), _heap: Box::new([i as u8; 32]) }).unwrap();
        }
        // Pop 1 via batch, leave 2 unconsumed for RingInner::drop
        let seen = rx.drain_batch(1, |t| assert_eq!(t.id, 8));
        assert_eq!(seen, 1);
        assert_eq!(drops.load(Ordering::Relaxed), 9);
    }
    // RingInner::drop must drop the remaining 2 items exactly once (total 11)!
    assert_eq!(drops.load(Ordering::Relaxed), 11);
}
```

---

## 5.1 Verify — Concrete Verification & Benchmark Plan

Execute on the builder's **WSL2 Ubuntu-22.04** and **native Windows 11** environments during Week 1 Days 5–6:

| Gate | Command | Pass Criteria | What It Proves |
|---|---|---|---|
| **1. Unit & Edge Tests** | `cargo test -p nc-ring` | 100% pass | Capacity boundaries (`cap=2`, non-pow2 panic), wraparound across simulated `usize::MAX - 4` starting cursor, `Drop` counts |
| **2. `loom` Model Check** | `RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release` | Exhaustive pass on valid `nc-ring`; `#[should_panic]` (or separate ignored negative test) fails on broken `Relaxed` spike | `Acquire`/`Release` correctness under C11 memory model across all interleavings (`cap=2` w/ `preemption_bound=None`; `cap=4` w/ `preemption_bound=Some(3)`) |
| **3. `Miri` Stacked Borrows** | `cargo +nightly miri test -p nc-ring` | Zero UB, zero leaks, zero data races | Pointer provenance & `NonNull` / `UnsafeCell` soundness under strict Stacked Borrows |
| **4. `Miri` Tree Borrows + Multi-Seed** | `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-many-seeds=0..32" cargo +nightly miri test -p nc-ring` | Zero UB across all 32 seeds | Schedule & weak-memory resilience under Tree Borrows |
| **5. 100M Sequence Stress** | `cargo test -p nc-ring --release -- --ignored stress_100m` | 0 lost, 0 duplicated, exact `0..100_000_000` monotonic sequence; 2nd run with periodic `drop`-on-full checks | Multi-lap `usize` continuity & real multi-core cache coherency under load |
| **6. Comparative Benchmark** | `cargo bench -p nc-ring` | Median + IQR recorded for `nc-ring` (cached vs uncached, 192B vs 256B), `rtrb 0.4.1`, `ArrayQueue 0.3.14`, `mpsc::sync_channel`; CPU pinned vs unpinned | Empirical verification of Rigtorp cache gain, 128B padding gain, and SPSC > MPMC/MPSC |

---

## 5.2 Red-Team — Adversarial Audit of Our Proposed `nc-ring` Design

1. **What if `Drop` of `T` panics inside `RingInner::drop` or `CommitGuard::drop`?**
   - *Attack:* If `T::drop` panics mid-loop, a naive implementation leaks the backing `Box` slice or leaves `tail` un-advanced (triggering the `rtrb` `RUSTSEC-2026-0274` double-free class).
   - *Mitigation:* Spike 1 uses an RAII `FreeSlice` guard inside `RingInner::drop` (advancing `tail` before each drop while exclusive `&mut self` is held) and an `AdvanceTail` post-drop RAII guard inside `CommitGuard::drop` (so `tail` is never published to the concurrent producer until *after* `assume_init_drop()` finishes, yet still advances on unwind). Additionally, `PacketSlot` is `Copy` (`needs_drop == false`), which cannot panic on drop.
2. **What if a panic occurs inside `try_write_with` closure `f` on a `T: Drop` type after partial initialization?**
   - *Attack:* `f(&mut MaybeUninit<T>)` writes to fields, panics before returning, and `head` is not incremented (safe—slot stays uninit). No leak for `PacketSlot: Copy`; for general `T` containing heap pointers inside `MaybeUninit`, `MaybeUninit` won't drop half-initialized heap fields unless `f` constructs `T` locally first and calls `slot.write(val)`. Document this safety contract cleanly on `try_write_with`.
3. **What if the consumer falls completely asleep (`park_timeout`) and `Producer` quits without waking it?**
   - *Attack:* On shutdown (`Producer` dropped), the consumer might stay parked for up to `1 ms`, or loop indefinitely if using infinite `park()`.
   - *Mitigation:* Add an `AtomicBool` `closed` flag (or `Arc::strong_count` check on slow empty path / explicit `shutdown` signal) and never use unbounded `park()` without `park_timeout(Duration::from_micros(500))`.
4. **What if WSL2 virtualized scheduling hides false-sharing or distorts latency benchmarks?**
   - *Attack:* Hyper-V vCPU scheduling in WSL2 abstracts P-core/E-core topology, so `core_affinity` in WSL2 may not map 1:1 to physical P-cores the way bare-metal Linux or native Windows 11 does.
   - *Mitigation:* Run Criterion SPSC benchmarks on **both** native Windows 11 (`x86_64-pc-windows-msvc`) and WSL2 Ubuntu-22.04, recording exact OS/environment per [`about.md` Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L808).
5. **What if `drain_batch` holds `&T` references across a `CachePadded` slot boundary while `Producer` wraps around?**
   - *Attack:* Could `Producer` overwrite a slot `drain_batch` is currently reading?
   - *Check:* **No**, because `tail` is updated **only inside `CommitGuard::drop`** *after* `visitor` finishes reading all `n` slots! Until `tail.store(new_tail, Release)` executes, `Producer` sees those `n` slots as occupied and cannot wrap onto them.

---

## 5.3 ADRs — Architecture Decision Records

### ADR-7.1: Build Custom `nc-ring` SPSC Ring Buffer Over Third-Party Crates
- **Context:** NetChronos needs an ultra-fast, zero-allocation SPSC queue between capture and writer threads, and must demonstrate low-level concurrency mastery ([`about.md` Sections 3 & 9](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L87)).
- **Decision:** Build `crates/nc-ring` in-house (~250 LOC, zero runtime dependencies) and include `rtrb` (`0.4.1`), `crossbeam_queue::ArrayQueue` (`0.3.14`), and `std::sync::mpsc::sync_channel` solely as Criterion benchmark baselines.
- **Consequences:** Full ownership of cache layout, `loom`/`Miri` hooks, and zero-copy packet slot APIs; assumes ~2 days of engineering + verification effort (Days 5–6).

### ADR-7.2: `Acquire`/`Release` Ordering With Rigtorp Cached Remote Indices and Monotonic `usize` Power-of-Two Arithmetic
- **Context:** Uncached `Acquire` loads bounce cache lines across cores on every operation; `SeqCst` emits unnecessary store fences (`MFENCE`/`XCHG`) on x86-64; non-power-of-two modulo adds division latency and breaks `usize::MAX` wraparound.
- **Decision:** Enforce `cap.is_power_of_two() && cap >= 2`, use monotonic `usize` `head`/`tail` with `& (cap - 1)` masking, store `local_head`/`cached_tail` on `Producer` and `local_tail`/`cached_head` on `Consumer`, and synchronize strictly with `Acquire`/`Release`.
- **Consequences:** Zero cross-core atomic reads on the fast path, zero CAS loops, and provable `usize` wraparound continuity.

### ADR-7.3: 128-Byte Cache Padding (`CachePadded`) on `x86_64` and `aarch64`
- **Context:** `about.md` uses `#[repr(align(64))]`, leaving `buf_meta`, `head`, and `tail` vulnerable to Intel's 128-byte L2 spatial prefetcher on the i5-13420H and native 128-byte cache lines on Apple Silicon.
- **Decision:** Wrap `BufMeta`, `head`, and `tail` individually in a zero-dependency `CachePadded<T>` (`#[repr(align(128))]` on `x86_64`/`aarch64`/`powerpc64`, `64` otherwise).
- **Consequences:** Adds ~384 bytes per ring instance (negligible) while eliminating cross-core and prefetcher-induced false sharing.

### ADR-7.4: Fixed `256`-Byte `PacketSlot` (`16B` Metadata + `240B` Payload) Instead of `192B` or Variable-Length Bip-Buffer
- **Context:** `about.md` recommends `snaplen = 128` (`192B` slot), yet Eth(14)+VLAN(4)+max IPv4(60)+max TCP(60) = `138` bytes (> 128B!), DNS QNAME needs additional headroom, and `192B` (`3 × 64B`) causes adjacent slots to overlap in 128B prefetcher pairs.
- **Decision:** Standardize v1 on a `Copy`, `#[repr(C, align(64))]` **`256`-byte** `PacketSlot` (`ts_ns: u64`, `wire_len: u32`, `cap_len: u16`, `flags: u16`, `data: [u8; 240]`) with default `snaplen = 240` (keep `192B` vs `256B` as an explicit Criterion ablation check). Reject variable-length bip-buffer (`bbqueue`) for v1 due to tail-wrap fragmentation and verification complexity.
- **Consequences:** `16,384` slots occupy `4 MiB` (fits comfortably inside the i5-13420H's 12 MB L3 cache); `65,536` slots occupy `16 MiB`. Eliminates truncation on max-option IPv4/TCP and basic DNS packets.

### ADR-7.5: Split `Producer`/`Consumer` API, Zero-Copy `try_write_with` + `drain_batch`, and Drop-on-Full Capture Policy
- **Context:** `about.md`'s `Arc<Ring<T>>` `&self` sketch allows safe-Rust data race UB; `try_push(T)` double-copies 256B structs; blocking capture stalls libpcap kernel buffers.
- **Decision:** Expose non-`Clone`, `!Sync`, `Send` `Producer<T>` and `Consumer<T>` with `&mut self` methods, primary zero-copy `try_write_with` + batched `drain_batch`, and strict non-blocking drop-on-full (`dropped_ring` counter) on producer with 3-tier adaptive backoff (`spin_loop` $\rightarrow$ `yield_now` $\rightarrow$ `park_timeout`) on consumer.
- **Consequences:** Eliminates safe-Rust multi-producer/consumer UB at compile time and guarantees deterministic non-blocking capture under overload.

### ADR-7.6: Mandatory Dual Verification Gate (`loom 0.7.2` + `Miri` Tree/Stacked Borrows + 100M Stress)
- **Context:** Neither `loom` nor `Miri` alone proves complete soundness (`loom` misses raw-pointer aliasing UB; `Miri` runs one RNG schedule per seed rather than exhaustive interleavings; x86-64 TSO hides `Relaxed` ordering bugs).
- **Decision:** Require `nc-ring` CI to pass (1) `loom` exhaustive checks at `cap = 2..4` (plus a negative test proving broken `Relaxed` is caught), (2) `Miri` under both Stacked Borrows and `-Zmiri-tree-borrows -Zmiri-many-seeds=0..32`, and (3) a 100M-item sequence stress test.
- **Consequences:** High-confidence memory safety and cross-architecture (`x86-64` + `ARM64`) correctness.
