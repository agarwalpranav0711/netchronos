# Domain 6: Rust Learning Path, Ecosystem Audit & Crate Selection Strategy

> **Domain:** 6 — Rust Ecosystem, Core Language Mapping, Build-vs-Crate & Workspace Architecture  
> **Priority:** P0  
> **Date:** 2026-12-14  
> **Author Role:** Senior Systems Engineer & Research Mentor  
> **Primary Reference:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md)  
> **Builder Baseline:** 2nd-year B.Tech CS (BMU) + IIT Madras BS Data Science (sem 3 complete); strong Python/TS/JS & WebGPU (`mosaic`), binary/signal tooling (`quantum-qtrace`); Rust fluency pending D24 self-assessment  
> **Target Environment:** ASUS Vivobook K3605VC (Intel Core i5-13420H, 16 GB RAM), Windows 11 (`rustc 1.97.1` / `cargo 1.97.1` `stable-x86_64-pc-windows-msvc` on `D:\DEV Tools\Rust`) + WSL2 Ubuntu-22.04 (`D:\wsl`)

---

## A. Builder Context & Language Calibration (Python / TS / WebGPU -> Rust 1.97.1)

The goal of Domain 6 is not to "learn all of Rust." It is to learn the **exact ~35% of Rust** required to build, verify, and ship NetChronos cleanly—and to deliberately ignore the rest until `v0.1.0` is tagged.

Because you already think comfortably in TypeScript, Python, and WebGPU compute buffers (`ArrayBuffer`, typed views, explicit byte offsets, deterministic data-parallel pipelines), your fastest path is **conceptual translation** rather than treating Rust like a first programming language:

| Familiar Concept (TS / Python / WebGPU) | Rust Equivalent in NetChronos | Where It Matters Most |
|---|---|---|
| `Uint8Array` / `memoryview` slice without copying | `&[u8]` (shared borrowed slice) | Zero-copy packet views in `nc-parse` |
| `DataView.getUint16(offset, false)` / `struct.unpack(">H")` | `u16::from_be_bytes([b[0], b[1]])` or `slice::split_first_chunk::<2>()` | Network byte order (big-endian) parsing |
| `DataView.setUint64(offset, val, true)` / `Float32Array` | `val.to_le_bytes()` | NCHR columnar disk format & WS binary frames |
| TypeScript discriminated union `type Res = Ok \| Err` | `enum ParseError` + `Result<PacketMeta, ParseError>` | Non-panicking untrusted input parsing |
| WebGPU `GPUBuffer` staging & alignment rules | `#[repr(align(64))]`, `#[repr(C)]`, `Box<[UnsafeCell<MaybeUninit<T>>]>` | `nc-ring` cache-line isolation & preallocated slots |
| JS single-threaded event loop vs Web Worker `SharedArrayBuffer` | `Send` / `Sync` marker traits + `Acquire` / `Release` atomics | Enforcing SPSC producer/consumer boundaries at compile time |

**Calibration Rule (Pending D24):**
- If D24 shows you already write idiomatic `Result`/`Iterator`/lifetime code fluently, compress Section G (Bootcamp) into **1 day** of workspace + `loom`/`Miri` ramp-up.
- If D24 shows Rust is fresh (<100 hours), execute the **full 3-day Bootcamp** in Section G *before* touching Week 1 of [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L727-L781) and adopt the tightened 6-week contingency track in Section H.

---

## B. Core Rust Concepts Mapped Directly to NetChronos

Every concept below maps directly to a concrete module in NetChronos. Skip abstract exercises; anchor every mental model to bytes, packets, slots, or segments.

### 1. Ownership, Borrowing & Lifetimes on Byte Slices (`&[u8]`)
- **The Rule:** Every value has one owner; you may have either *any number* of shared immutable borrows (`&[u8]`) OR *one* exclusive mutable borrow (`&mut [u8]`)—never both simultaneously.
- **NetChronos Mapping (`nc-capture` -> `nc-ring` -> `nc-parse`):**
  - `pcap` gives you a transient `Packet<'a>` borrowing libpcap's internal kernel-mapped ring buffer. You **cannot** push `packet.data: &[u8]` into `nc-ring` because libpcap overwrites that buffer on the next `next_packet()` call. Therefore, the capture thread copies `min(caplen, 128)` bytes into a fixed `RawSlot { ts_us: u64, wire_len: u32, cap_len: u16, data: [u8; 128] }` owned by `nc-ring`.
  - On the consumer side, `nc-parse` takes `slot.payload(): &[u8]` and returns:
    1. An **owned, lifetime-free `Copy` summary**: `PacketMeta` (~36–40 bytes; fits in registers, pushed into `FlowTable` and `BlockBuilder`).
    2. An optional **lifetime-tied view** `DnsQueryView<'a>` borrowing `qname_bytes: &'a [u8]` directly from `&'a [u8]` when DNS inspection is needed—zero `String` or `Vec` allocations on the hot path.
- **Mental Model:** Lifetimes (`'a`) do not extend how long data lives; they *prove* to the compiler that `DnsQueryView<'a>` never outlives the ring slot or packet buffer it inspects.

### 2. Enums, Pattern Matching & Error Handling (`thiserror` vs Manual `Error`)
- **Exhaustive Enums:** Network protocols and parser failures are closed sets: `TransportProto { Tcp, Udp, Other(u8) }`, `ParseError { Truncated { needed: usize, got: usize }, BadIpVersion(u8), BadHeaderLen(u8), NonFirstFragment, UnsupportedEtherType(u16), DnsPointerLoop }`. No null/undefined sentinel traps.
- **`thiserror` (`2.0.21`) vs Manual `Display + std::error::Error`:**
  - **Use manual `Display` + `std::error::Error`** in leaf/hot-path crates (`nc-ring`, `nc-parse`, `nc-types`): ~20 lines of trivial `match` code saves proc-macro compilation (`syn`/`quote`) in leaf crates and keeps `nc-parse` zero-dependency (ideal for fuzzing and `Miri`).
  - **Use `thiserror 2.0.21`** in orchestration/I/O crates (`nc-store`, `nc-capture`, `nc-server`, `nc-cli`) where errors wrap multiple upstream sources (`std::io::Error`, `pcap::Error`, `lz4_flex::block::DecompressError`, CRC mismatch) via `#[from]` and `#[error("...")]`.
  - **Never** use `anyhow` inside library crates (`nc-*`); keep typed enums in libraries and reserve `anyhow` (or formatted CLI error reporting) strictly for `nc-cli` if desired.
  - **Hot-path rule:** Never allocate `format!(...)` inside `ParseError`. Keep `ParseError` `Copy + Clone + Eq` (`<= 24` bytes) so incrementing per-error-variant counters (`errors.truncated += 1`) is a single branch with zero heap traffic.

### 3. Traits (Zero-Cost Generics vs Trait Objects)
- **Static Dispatch (`impl Trait` / `<S: PacketSource>`):** Use generic bounds for hot-path abstractions: e.g., `trait PacketSource { fn next_frame(&mut self, dst: &mut RawSlot) -> Result<bool, CaptureError>; }` implemented by `LivePcapSource` and `FileReplaySource`. Monomorphization inlines the loop cleanly with zero vtable indirection.
- **Dynamic Dispatch (`&dyn ColumnDecoder`):** Only acceptable in cold/query setup paths (`nc-store` query filters or `nc-cli` subcommand wiring).
- **Standard Library Traits to Know Cold:** `Copy`/`Clone`, `Debug`, `PartialEq`/`Eq`/`Hash` (for `FlowKey`), `Default`, `TryFrom<&[u8]>`, `AsRef<[u8]>`, and `Drop` (for cleaning up initialized elements in `nc-ring`).

### 4. Modules & Cargo Workspaces (Rust 1.97.1 & Edition 2024)
- **Crate vs Module:** Split into workspace crates only when **compilation boundaries, test harnesses (`loom`, `fuzz`), or dependency weight (`tokio`/`axum`, `pcap`)** differ. Inside a crate, use clean submodules (`nc-parse/src/{eth,ipv4,tcp,udp,dns}.rs`).
- **Workspace Features (Rust 1.85–1.97.1):**
  - `edition = "2024"` + `resolver = "3"` (MSRV-aware resolver honoring `rust-version`).
  - `[workspace.package]` & `[workspace.dependencies]` for single-source dependency versions.
  - `[workspace.lints]` + `lints.workspace = true` so `clippy` rules propagate identically to every `nc-*` crate.
  - **Rust 1.97.0+ Native `build.warnings = "deny"`:** Configured in `.cargo/config.toml` (or `CARGO_BUILD_WARNINGS=deny`), replacing `RUSTFLAGS="-Dwarnings"` which invalidated Cargo's incremental build cache.

### 5. `unsafe` Rust Invariants & Scope Isolation
- **Golden Rule:** NetChronos should have `#[deny(unsafe_code)]` at the workspace lint level (`[workspace.lints.rust] unsafe_code = "deny"`), overridden **only** with `#[allow(unsafe_code)]` in two audited modules:
  1. `nc-ring/src/spsc.rs` (`UnsafeCell<MaybeUninit<T>>` slot access + `unsafe impl<T: Send> Sync for Ring<T>`).
  2. `nc-store/src/mmap.rs` (only if `memmap2` is enabled; positional I/O `pread`/`seek_read` requires **zero `unsafe`**).
- **Every `unsafe` block MUST carry a `// SAFETY:` comment** stating the exact mathematical/aliasing invariants guaranteed by prior checks (e.g., *"Producer is sole writer of `head`; `head.wrapping_sub(tail) < cap` guarantees slot `head & mask` is currently uninitialized and unaliased by consumer"*).
- **Never use `unsafe` in `nc-parse`:** Untrusted network bytes must never touch `get_unchecked` or raw pointer casts. Modern Rust slice primitives give identical assembly safely (see B.11).

### 6. `Send`, `Sync`, and Type-Level Handle Splitting
- **`Send`:** Safe to transfer ownership to another thread.
- **`Sync`:** Safe for `&T` to be shared across threads concurrently (`T: Sync` iff `&T: Send`).
- **Why `UnsafeCell<T>` is `!Sync`:** `std::cell::UnsafeCell` intentionally removes `Sync` because unsynchronized interior mutation from two threads is a data race.
- **How `nc-ring` Becomes Sound:**
  - `Ring<T>` contains `Box<[UnsafeCell<MaybeUninit<T>>]>`, so the compiler marks it `!Sync`.
  - We write `unsafe impl<T: Send> Sync for Ring<T> {}` (note: `T: Send`, *not* `T: Sync`, because items move *across* threads from producer to consumer without being read concurrently!).
  - **Critical upgrade over `about.md` Section 9:** Do **not** expose `Arc<Ring<T>>` directly to callers with `pub fn try_push(&self)` / `pub fn try_pop(&self)`! If two threads call `try_push(&self)` simultaneously on `Arc<Ring<T>>`, `head` suffers a data race and **UB** occurs. Instead, split `Ring::new(cap)` into `(Producer<T>, Consumer<T>)`, where each holds `Arc<Ring<T>>` privately, implements `Send`, does **NOT** implement `Clone` or `Sync`, and guarantees *at compile time* that at most one producer and one consumer exist.

### 7. `MaybeUninit<T>` & Partial-Initialization `Drop` Safety
- In `nc-ring`, preallocating `[T; N]` with `Default` wastes CPU and forces `T: Default`. Using `Box<[UnsafeCell<MaybeUninit<T>>]>` avoids initializing slots up front.
- **Three invariants to uphold:**
  1. **Write before publish:** `(*slot.get()).write(val)` writes the payload *before* `head.store(next, Ordering::Release)`.
  2. **Assume init only when owned:** `(*slot.get()).assume_init_read()` reads the value out *before* `tail.store(next, Ordering::Release)`. Once read, the slot is logically **uninitialized again**—never call `assume_init_drop` on an already-popped slot!
  3. **Implement `Drop for Ring<T>`:** When `(Producer, Consumer)` are dropped with `k` items still buffered (`tail != head`), `Ring<T>::drop` must loop `while tail != head` and call `assume_init_drop()` (via `std::mem::needs_drop::<T>()`) so non-`Copy` types don't leak.

### 8. Memory Layout: `#[repr(C)]`, `#[repr(align(64))]`, Padding & Alignment
- **`#[repr(Rust)]` (default):** Rust freely reorders struct fields to minimize padding and gives *no* stability guarantee across compiler runs. Never cast a `#[repr(Rust)]` struct to/from disk or wire bytes.
- **`#[repr(align(64))]`:** Forces 64-byte alignment (matching Intel Core i5-13420H L1/L2 cache line size). Placing `Padded(AtomicUsize)` on `head` and `tail` prevents **false sharing**—where core 0 writing `head` invalidates the cache line holding `tail` on core 1. (Note: on modern Intel/AMD prefetchers that fetch adjacent cache lines, `#[repr(align(128))]` is an easy microbenchmark experiment in Week 2).
- **`#[repr(C)]`:** Preserves declaration order and C ABI alignment rules. Beware **implicit padding bytes**: a `#[repr(C)]` struct containing `(u8, u32)` has 3 uninitialized padding bytes between fields—interpreting that struct as `&[u8]` without `zerocopy::IntoBytes` can leak uninitialized stack bytes (UB!). For NetChronos `nc-store` and `nc-parse`, explicit field-by-field `to_le_bytes()` / `from_be_bytes()` encoding avoids `#[repr(C)]` alignment/padding hazards entirely.

### 9. Checked & Wrapping Arithmetic
Two classes of arithmetic bugs break packet engines:
- **Intentional Wraparound (Modular Counters):**
  - `nc-ring`: `head` and `tail` monotonically increment via `head.wrapping_add(1)`. Occupancy is `head.wrapping_sub(tail)` even across `usize::MAX` wraparound! (Condition: `cap` is a power of two and `cap <= isize::MAX + 1`).
  - `nc-flow` TCP Sequence Numbers: 32-bit TCP `seq` wraps at $2^{32}$. Checking if `seq < max_seq_end` **must** use serial-number arithmetic: `(seq.wrapping_sub(max_seq_end) as i32) < 0`. Plain `seq < max_seq_end` breaks on every 4 GB transfer.
- **Untrusted Input Overflow Prevention (Checked Math):**
  - In `nc-parse`, IPv4 `total_len`, `ihl * 4`, and TCP `data_offset * 4` come from untrusted bytes. Using `offset + len` in debug mode panics on overflow and in release mode silently wraps! Always use `checked_add`, `checked_sub`, or slice splitting (`split_at_checked`), returning `Err(ParseError::...)` instead of panicking or wrapping.

### 10. Endianness (`from_be_bytes` vs `to_le_bytes`)
- **Wire / Network Byte Order (`nc-parse`):** Big-endian (`u16::from_be_bytes`, `u32::from_be_bytes`). Note: `pcap` / `pcap-file` classic file headers encode their *pcap record header* (`ts_sec`, `ts_usec`, `incl_len`, `orig_len`) in the writer's endianness (determined by magic `0xa1b2c3d4` vs `0xd4c3b2a1`), while the *packet payload bytes inside* are always network big-endian!
- **Storage & Browser Wire Protocol (`nc-store`, `nc-server`):** Little-endian (`to_le_bytes` / `from_le_bytes`). On x86_64 (Intel i5-13420H) and WebAssembly/Browser `TypedArray` (`Float32Array`, `Uint32Array`), native byte order is little-endian, so WebSocket binary frames deserialize in JS with zero byte-swapping.

### 11. Iterators vs Loops & Bounds-Check Elision
Why `nc-parse` does **not** need `unsafe { slice.get_unchecked(...) }`:
- In Rust, every `buf[i]` inserts a runtime bounds check + panic branch unless LLVM proves the index is in bounds.
- **Pattern 1 — Exact Prefix Splitting (`split_first_chunk::<N>()`, stabilized Rust 1.77):**
  ```rust
  let (hdr, rest) = buf.split_first_chunk::<20>().ok_or(ParseError::Truncated)?;
  let ihl = ((hdr[0] & 0x0f) as usize) * 4;
  let total_len = u16::from_be_bytes([hdr[2], hdr[3]]);
  ```
  Because `hdr` has type `&[u8; 20]`, LLVM statically knows `hdr[0..20]` are all valid—**zero bounds checks** on every field read inside `hdr`, with 100% safe Rust!
- **Pattern 2 — Checked Slicing (`split_at_checked`, stabilized Rust 1.80):**
  ```rust
  let (options_and_hdr, payload) = buf.split_at_checked(ihl).ok_or(ParseError::Truncated)?;
  ```
- **Pattern 3 — `chunks_exact(N)` in `nc-store` / `nc-server`:** Iterating `.chunks_exact(8)` lets LLVM strip bounds checks inside the loop and emit SIMD vector loops for columnar scans/aggregations, handling tail elements with `.remainder()`.

---

## C. Curated Learning Resources & Explicit "Skip for v1" Scope Fence

### Recommended Resources (Ordered by Timing)

| Resource | Exact Focus for NetChronos | When to Read | Link |
|---|---|---|---|
| **The Rust Programming Language (Brown Interactive Edition)** | Ch. 4 (Ownership), Ch. 6 (Enums/Match), Ch. 9 (Errors), Ch. 10 (Generics/Traits/Lifetimes), Ch. 14 (Workspaces) | Bootcamp Days 1–2 | [rust-book.cs.brown.edu](https://rust-book.cs.brown.edu/) |
| **Rust by Example** | Slices, bitwise ops, `From`/`TryFrom`, custom `Error` implementations | Bootcamp Days 1–2 (quick syntax reference) | [doc.rust-lang.org/rust-by-example](https://doc.rust-lang.org/rust-by-example/) |
| **Rust Atomics and Locks** (Mara Bos) | Ch. 1 (Basics/`UnsafeCell`), Ch. 2 (Atomics), Ch. 3 (`Acquire`/`Release` vs `SeqCst`), Ch. 4/6/7 (Building `SpinLock`/`Arc`/SPSC/Hardware memory ordering) | Bootcamp Day 3 + Week 1 (`nc-ring`) | [marabos.nl/atomics](https://marabos.nl/atomics/) |
| **The Rustonomicon** | Selected chapters ONLY: *Data Layout (`repr(C)`) *, *Working with Uninitialized Memory (`MaybeUninit`)*, *Send & Sync*, *Atomics* | Week 1 (`nc-ring` review) | [doc.rust-lang.org/nomicon](https://doc.rust-lang.org/nomicon/) |
| **The Rust Performance Book** (Nicholas Nethercote) | *Bounds Checks*, *Inlining*, *Hashing*, *Allocations*, *Profiling* | Week 2 (`nc-store` & Criterion tuning) | [nnethercote.github.io/perf-book](https://nnethercote.github.io/perf-book/) |
| **Rust for Rustaceans** (Jon Gjengset) | Ch. 1–4 (Foundations, Types, Designing Interfaces, Error Handling), Ch. 8–9 (Concurrency, Unsafe) | Week 2–3 (polishing crate APIs & interview prep) | [nostarch.com/rust-rustaceans](https://nostarch.com/rust-rustaceans) |

### Explicitly SKIP for v1 (Scope Fence)
Do not spend a single hour of your semester break on these until `v0.1.0` is tagged:
1. **Async internals (`Future::poll`, custom `Waker`, `Context`, `Pin` / `Unpin`, self-referential futures):** `axum` + `tokio` only need `async fn` handlers calling blocking-isolated query engines (`tokio::task::spawn_blocking`) and `axum::extract::ws`. You never write a `Future` implementation by hand.
2. **Procedural Macros (`proc-macro2`, `syn`, `quote`):** Zero need to write derive macros; `#[derive(...)]` macros from `thiserror`/`serde` (if used on config/control JSON) suffice.
3. **Higher-Ranked Trait Bounds (`for<'a>`) & Generic Associated Types (GATs):** Avoid generic streaming-iterator designs for `nc-capture` / `nc-store`; simple `while let Some(...) = reader.next_frame(&mut slot)?` methods need zero GATs.
4. **`no_std` / Custom Global Allocators (`GlobalAlloc`):** NetChronos targets Linux/Windows host binaries; avoid `no_std` plumbing.
5. **Inline Assembly (`std::arch::asm!`) & Manual Nightly Portable SIMD:** `crc32fast` handles hardware CRC32, and LLVM auto-vectorizes `chunks_exact` on columnar scans.
6. **Complex `const` Generics:** Stick to simple fixed array sizes like `split_first_chunk::<14>()`.

---

## D. Crate Ecosystem Audit (Verified Dec 2026 Versions, Status & Trade-offs)

All versions, licenses, and MSRVs below were verified against crates.io / docs.rs as of **December 2026** (`rustc 1.97.1` satisfies every crate's MSRV).

| Crate | Verified Latest (Dec 2026) | License | MSRV | Maintenance Status | NetChronos Trade-off & Recommendation |
|---|---|---|---|---|---|
| **`pcap`** | `2.5.0` | MIT | *Not pinned* (FFI to libpcap/Npcap) | **Active / Maintenance** (`rust-pcap/pcap`) | **USE for live capture (`nc-capture`).** Essential FFI wrapper over `libpcap` (Linux/WSL2) & Npcap (Windows). *Gotcha:* `Capture::next()` was renamed to `next_packet()` in 2.x; blocking API must run on dedicated OS thread, never inside Tokio async workers. |
| **`pcap-file`** | `3.0.0` (Nov 2026) | MIT / Apache-2.0 | *Not pinned* | **Active** (pure Rust) | **USE for `.pcapng` & fallback replay (`nc-capture`).** Pure Rust, handles both legacy `.pcap` and modern `.pcapng` (Wireshark/tshark default!). Keep a tiny 40-line classic `.pcap` reader as a Day-1 exercise, then lean on `pcap-file` for real-world `.pcapng` fixtures. |
| **`etherparse`** | `0.21.1` | MIT OR Apache-2.0 | Modern stable | **Active** (`JulianSchmid/etherparse`) | **DEV-DEP / TEST ORACLE only.** Zero-allocation Ethernet/802.1Q/IPv4/IPv6/TCP/UDP/ICMP parser (no DNS). Don't use in production `nc-parse` (writing the parser is core resume proof), but use in golden/proptest tests to verify `nc-parse` field-for-field against `etherparse` + `tshark`. |
| **`smoltcp`** | `0.14.0` (`wire` module) | 0BSD | Embedded-friendly | **Active** | **SKIP for NetChronos.** Bare-metal `no_std` TCP/IP stack (`EthernetFrame`, `Ipv4Packet`, `TcpPacket::new_checked`). Crucially, `smoltcp::wire` does **not** natively parse IEEE 802.1Q VLAN tags (`about.md` requires VLAN skipping!) nor DNS. |
| **`zerocopy`** | `0.8.66` | BSD-2-Clause OR Apache-2.0 OR MIT | `1.56.0` | **Very Active** (Google/AWS/MS ecosystem) | **OPTIONAL / DEFER.** Granular conversion & marker traits (`FromBytes`, `KnownLayout`, `Immutable`, `Unaligned`) + first-class DSTs. Safer than raw pointer casts for wire structs if wrapped with `zerocopy::byteorder::network_endian::{U16, U32}`. Still unnecessary for v1 `nc-parse` because `split_first_chunk` + `from_be_bytes` is simpler, zero-dep, and easier to explain in interviews. |
| **`bytemuck`** | `1.25.2` (Jul 2026) | Zlib OR Apache-2.0 OR MIT | `1.34` | **Stable / Mature** | **SKIP.** Simpler `Pod`/`Zeroable` bit-casting designed for GPU/aligned structs (great for WebGPU `mosaic`, awkward for unaligned big-endian packet headers and variable-length IPv4/TCP options). |
| **`nom`** | `8.0.0` (Jan 2025) | MIT | `1.65.0` | **Active** (Major v8 refactor) | **SKIP.** v8 unified `Input` & `Parser` trait (`.parse(input)` fluent chains). Great for text grammars, but unnecessary dependency & learning detour for fixed-offset binary headers + bitfield flags + bounded DNS label jumps. Hand-written slice checks are faster to write, easier to fuzz, and stronger on a systems resume. |
| **`memmap2`** | `0.9.12` | MIT OR Apache-2.0 | `1.65.0` | **Active / Stable** | **OPTIONAL / PHASE 2 (`nc-store`).** `Mmap::map` is **`unsafe`** because external file truncation/modification causes `SIGBUS`/UB, and on Windows mapped files lock against deletion (interfering with segment retention!). Start with safe positional I/O (`pread` on Unix / `seek_read` on Windows) + `BufReader`; benchmark `memmap2` later on sealed read-only segments. |
| **`tokio`** | `1.54.2` (Dec 11, 2026) | MIT | `1.85.0` | **Very Active** *(Note: `1.54.0` yanked)* | **USE (`nc-server`, `nc-cli`).** Industry-standard async runtime (`rt-multi-thread`, `macros`, `net`, `sync`, `time`). Pin `>=1.54.2` to avoid the yanked `1.54.0` interval race advisory. Isolate strictly to `nc-server`—capture & writer stay plain OS threads! |
| **`axum`** | `0.8.9` (Apr 2026) | MIT | `1.80.0` | **Very Active** | **USE (`nc-server`, feature `"ws"`).** Built-in WebSocket support (`axum::extract::ws::Message::Binary(Bytes)`), meaning **zero need for `tokio-tungstenite` (`0.30.0`)**. `bytes::Bytes` allows cheap reference-counted broadcast of binary live-bucket frames to connected browsers. |
| **`crossbeam`** | `0.8.5` | MIT OR Apache-2.0 | `1.61.0` | **Mature / Maintenance** | **SKIP (or `crossbeam-channel` only if needed for non-hot-path UI broadcast).** `ArrayQueue` is MPMC with CAS/RMW loops—overkill for SPSC capture->writer where hand-written wait-free SPSC (or `rtrb`) shines. For `writer -> tokio` live bucket fanout, `tokio::sync::broadcast` / `watch` or `mpsc::try_send` is cleaner. |
| **`rtrb`** | `0.4.1` | MIT OR Apache-2.0 | `1.38` | **Stable / Feature-Complete** | **DEV-DEP / BENCHMARK BASELINE & FALLBACK.** Dedicated wait-free SPSC ring buffer (`mgeier/rtrb`). Build your own `nc-ring` for resume credibility + `loom`/`Miri` mastery, and benchmark `nc-ring` head-to-head against `rtrb 0.4.1` in Criterion! |
| **`ahash`** | `0.8.16` (Dec 2026) | MIT OR Apache-2.0 | `1.63.0` | **Active** | **USE (`nc-flow`).** Fast AES-NI hardware-accelerated keyed hasher with **strong HashDoS resistance**. Crucial for `nc-flow`'s 5-tuple table under untrusted traffic / SYN floods! *(Alternative: `foldhash 0.2.0` has smaller map overhead & minimal DoS resistance, while `rustc-hash`/`fxhash` has ZERO HashDoS protection).* |
| **`crc32fast`** | `1.5.6` (Nov 2026) | MIT OR Apache-2.0 | Baseline (SIMD optimizations may target 1.89+) | **Active** | **USE (`nc-store`).** Hardware-accelerated CRC32 (SSE4.2/PCLMULQDQ on x86_64) for block & footer integrity checks. Never hand-roll CRC32. |
| **`lz4_flex`** | `0.14.2` | MIT | `1.81` | **Active** | **USE (`nc-store` default block compressor).** Pure Rust LZ4 with zero C toolchain friction across Windows MSVC & WSL2, delivering ~2.0–3.0+ GB/s decompression for instant scrubbing queries. |
| **`zstd`** | `0.14.5` (Nov 2026) | BSD-3-Clause | `1.64.0` | **Active** (also `0.13.6` track) | **OPTIONAL / ABLATION (`nc-store`).** FFI wrapper over C `libzstd` (~20–30% smaller than LZ4, ~0.8–1.2 GB/s decompression). Requires C compiler (`cl.exe` on Windows / `gcc` in WSL2). Keep behind a Cargo feature `zstd` for the compression ablation study rather than mandatory v1 build path. |
| **`criterion`** | `0.8.2` (Feb 2026) | Apache-2.0 OR MIT | `1.86.0` | **Active** | **USE (`dev-dependencies`).** Standard statistical micro-benchmark harness via `cargo bench` (`harness = false`). Do **not** install dormant `cargo-criterion`. |
| **`proptest`** | `1.12.0` (Oct 2026) | MIT OR Apache-2.0 | `1.88.0` | **Active** | **USE (`dev-dependencies`).** Property-based testing + input shrinking for `nc-parse` (random/mutated packets never panic), `nc-store` (DoD/varint/RLE round-trip invariant), and `nc-flow` (key normalization symmetry). |
| **`loom`** | `0.7.3` (Nov 2026) | MIT | `1.65.0` (0.7.x) | **Active** | **USE (`nc-ring` `[target.'cfg(loom)'.dependencies]` or dev-dep).** Exhaustive C11 memory-model permutation checker. *Caveat:* Requires `#[cfg(loom)]` shims swapping `std::sync::atomic` + `std::cell::UnsafeCell` for `loom::*`; high state explosion means small capacities (cap=2 or 4) and `LOOM_MAX_BRANCHES` bounds are mandatory. |
| **`thiserror`** *(bonus)* | `2.0.21` | MIT OR Apache-2.0 | `1.77.0` | **Active** | **USE in `nc-store`, `nc-capture`, `nc-server`.** Keep `nc-ring` and `nc-parse` dependency-free with manual `Display + Error`. |

---

## E. Build-vs-Use-a-Crate Matrix

Senior reviewers evaluate *judgment*: writing a ring buffer, zero-copy parser, and columnar encoder demonstrates CS depth; rewriting `libpcap` FFI or CRC32 SIMD wastes weeks for zero differentiation.

| Component | Decision | What You Write vs Crate Used | Why (Engineering + Resume + Risk Rationale) |
|---|---|---|---|
| **Live NIC Capture** (`nc-capture`) | **USE CRATE** | `pcap 2.5.0` | Cross-platform kernel capture (`AF_PACKET`/BPF/Npcap) + BPF filtering + kernel drop stats (`stats()`) cannot be safely/cleanly written in v1. |
| **PCAP / PCAPNG File Replay** (`nc-capture`) | **HYBRID (Crate default + 40-line Day-1 exercise)** | `pcap-file 3.0.0` (plus small hand-written classic `.pcap` reader on Day 1) | Classic `.pcap` (24B global + 16B pkt header) teaches endianness & file I/O in 40 lines; real Wireshark/tshark captures default to `.pcapng`, where `pcap-file` prevents format failures. |
| **SPSC Ring Buffer** (`nc-ring`) | **BUILD FROM SCRATCH** *(benchmark vs `rtrb`)* | Hand-written `Ring<T>` + `(Producer<T>, Consumer<T>)` (`rtrb 0.4.1` in `dev-deps` as baseline) | **Core resume proof:** `UnsafeCell`, `MaybeUninit`, `Acquire`/`Release`, `#[repr(align(64))]`, `Drop`, verified by `loom 0.7.3` + `Miri`. `rtrb` provides an honest ceiling comparison and a 1-hour fallback if blocked. |
| **Zero-Copy Packet Parser** (`nc-parse`) | **BUILD FROM SCRATCH** *(verify vs `etherparse`)* | Hand-written Eth/802.1Q/IPv4/TCP/UDP/DNS (`etherparse 0.21.1` in `dev-deps` as test oracle) | **Core resume proof:** safe untrusted-input parsing (`split_first_chunk`, `from_be_bytes`, bounded DNS jumps) with zero `unsafe`, tested via `proptest` + `cargo-fuzz` + `etherparse` differential tests. |
| **Flow Table & TCP Analysis** (`nc-flow`) | **BUILD LOGIC, USE HASHER** | Hand-written 5-tuple table, SYN-ACK RTT, wraparound retransmit heuristic, eviction + **`ahash 0.8.16`** | Writing an open-addressed hash table adds risk without upside; `std::collections::HashMap<FlowKey, Flow, ahash::RandomState>` (or `indexmap`/slab + `ahash`) gives HashDoS safety + speed. |
| **Columnar Encoder & Sparse Time Index** (`nc-store`) | **BUILD FROM SCRATCH** | Hand-written NCHR segment/block layout, delta-of-delta + zigzag + LEB128 varint, dict/RLE, binary-search sparse index, 1ms->10s aggregate rollups | **Core resume proof:** separates NetChronos from Parquet/SQLite wrappers; demonstrates data-oriented storage & query path separation. |
| **Block Integrity & Compression** (`nc-store`) | **USE CRATES** | `crc32fast 1.5.6` + `lz4_flex 0.14.2` (optional `zstd 0.14.5` feature) | SIMD CRC32 and LZ4/Zstd are solved primitives; use `lz4_flex` as default pure-Rust compressor after benchmarking raw column-encoded vs compressed B/pkt. |
| **Segment File Reading** (`nc-store`) | **BUILD SAFE POSITIONAL FIRST** | `std::fs::File` positional reads (`FileExt::read_at` / `seek_read`) first; `memmap2 0.9.12` optional later | Positional block reads (`read_exact_at`) avoid `unsafe { Mmap::map }` truncation UB and Windows file-locking conflicts during segment deletion. |
| **Incident Detector** (`nc-detect`) | **BUILD FROM SCRATCH** | Hand-written sliding windows, EWMA mean/variance, hysteresis | Small, self-contained numeric state machines; zero crate benefit. |
| **Query Server & Live WS** (`nc-server`) | **USE CRATES** | `tokio 1.54.2` + `axum 0.8.9` (`ws` feature) | Writing raw HTTP/1.1 + RFC 6455 WebSocket framing adds zero value to a packet recorder; `axum::extract::ws` delivers binary typed arrays cleanly. |
| **Test, Fuzz & Bench Harnesses** | **USE CRATES** | `criterion 0.8.2`, `proptest 1.12.0`, `loom 0.7.3`, `cargo-fuzz` (WSL2) | Industry-standard verification stack. |

---

## F. Rust 1.97.1 Workspace Architecture & Windows 11 + WSL2 Strategy

### 1. Modernized Workspace `Cargo.toml` (Rust 1.97.1 / Edition 2024)
Upgrade [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L703-L713) to use **Edition 2024**, **`resolver = "3"`**, **`[workspace.package]`**, **`[workspace.dependencies]`**, **`[workspace.lints]`**, and a dedicated **`crates/nc-types`** leaf crate:

```toml
[workspace]
resolver = "3"
members = ["crates/*"]
exclude = ["fuzz"] # cargo-fuzz owns its own Cargo.toml; prevents Windows MSVC build errors

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.97"
license = "MIT OR Apache-2.0"

[workspace.lints.rust]
unsafe_code = "deny" # override locally with #[allow(unsafe_code)] ONLY in nc-ring (+ optional mmap)

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
unwrap_used = "warn"
expect_used = "warn"
panic = "warn"
indexing_slicing = "warn" # nudges toward .get() / split_first_chunk() on untrusted paths

[workspace.dependencies]
nc-types   = { path = "crates/nc-types" }
nc-ring    = { path = "crates/nc-ring" }
nc-parse   = { path = "crates/nc-parse" }
nc-flow    = { path = "crates/nc-flow" }
nc-store   = { path = "crates/nc-store" }
nc-detect  = { path = "crates/nc-detect" }
nc-capture = { path = "crates/nc-capture" }
nc-server  = { path = "crates/nc-server" }

# External (verified Dec 2026)
pcap       = "2.5.0"
pcap-file  = "3.0.0"
etherparse = "0.21.1"
memmap2    = "0.9.12"
tokio      = { version = "1.54.2", features = ["rt-multi-thread", "macros", "net", "sync", "time", "signal"] }
axum       = { version = "0.8.9", features = ["ws"] }
rtrb       = "0.4.1"
ahash      = "0.8.16"
crc32fast  = "1.5.6"
lz4_flex   = "0.14.2"
zstd       = "0.14.5"
thiserror  = "2.0.21"
criterion  = { version = "0.8.2", features = ["html_reports"] }
proptest   = "1.12.0"
loom       = "0.7.3"

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
debug = "line-tables-only" # stack traces & flamegraphs without full DWARF bloat

[profile.bench]
inherits = "release"
```

And in `.cargo/config.toml` (taking advantage of **Rust 1.97.0+** native warning control without invalidating Cargo's incremental cache):
```toml
[build]
# Set via CI env `CARGO_BUILD_WARNINGS=deny` or toggle here for strict local builds
# warnings = "deny"
```

### 2. Clean Acyclic Crate DAG (`crates/nc-types` Solves Cross-Crate Coupling)
```
nc-types (0 external deps: PacketMeta, RawSlot, FlowKey, TcpFlags, Bucket, Incident)
   ├── nc-ring (0 runtime deps; dev/loom deps only)
   ├── nc-parse (0 runtime deps; dev: etherparse, proptest, criterion)
   ├── nc-flow (ahash, nc-types)
   ├── nc-detect (nc-types)
   ├── nc-store (crc32fast, lz4_flex, [zstd], thiserror, nc-types)
   ├── nc-capture (pcap, pcap-file, thiserror, nc-types)
   └── nc-server (tokio, axum, thiserror, nc-store, nc-detect, nc-flow, nc-types)
          └── nc-cli (orchestrates threads + runtime, criterion benches or per-crate benches)
```

### 3. Windows 11 (`D:\DEV Tools\Rust`) vs WSL2 Ubuntu-22.04 (`D:\wsl`) Split
Do **not** blindly run every tool on one OS. Leverage both sides of your machine deliberately:

| Workflow | Where to Run | Why & Exact Trap to Avoid |
|---|---|---|
| **Core library dev (`nc-types`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`), `clippy`, `proptest`, `criterion`, `nc-server` + Browser UI** | **Windows 11 native** (`D:\DEV Tools\Rust`, `rustc 1.97.1`) | Fastest IDE integration (`rust-analyzer`), zero WSL2 localhost/WS port forwarding quirks with Chrome/Canvas2D, fast NTFS builds. |
| **Miri (`cargo +nightly miri test`)** | **Windows 11 OR WSL2** (`--target x86_64-unknown-linux-gnu`) | Miri requires `nightly` + `rust-src` component (`rustup component add miri rust-src --toolchain nightly`). Cross-interpreting Linux target from Windows avoids incomplete Win32 OS shims. |
| **Live Capture (`pcap`), `tc netem`, Scapy Floods & `cargo-fuzz`** | **WSL2 Ubuntu-22.04 (`D:\wsl`) inside native Linux `ext4` (`~/netchronos`)** | **Critical Traps:** (1) `cargo-fuzz` (`libFuzzer`) breaks frequently on Windows MSVC linker/ASan; (2) Running `cargo-fuzz` or heavy builds on `/mnt/d/...` over WSL2's 9P filesystem tanks performance by 5–10x due to millions of corpus metadata ops. Sync/clone via git into WSL2 `ext4` (`~/work/netchronos`), never fuzz across `/mnt/d/`. (3) For Windows native `pcap`, Npcap + Npcap SDK `LIB` path would be required; WSL2 `libpcap-dev` + `setcap` + Linux `veth`/`tc netem` matches CI and Linux release binaries cleanly. |

---

## G. Concrete 3-Day Rust Bootcamp Plan (Exercises -> NetChronos Primitives)

Every exercise below lives directly inside your `netchronos` repo and becomes permanent Day-1 to Day-6 production/prototype primitives.

### Day 1: Ownership, Slices, Endianness & Error Enums -> `nc-types` + `nc-parse` (L2/L3) + Classic `.pcap` Reader
- **Morning (2–3h) — Concept & Reading:** Brown Rust Book Ch. 4 (`&[u8]` borrowing), Ch. 6 (`enum`/`match`), Ch. 9 (`Result`/`?`). Compare JS `DataView` vs Rust `split_first_chunk::<N>()` + `u16::from_be_bytes`.
- **Afternoon (4h) — Coding Exercise 1 (`crates/nc-types` + `crates/nc-parse/src/eth.rs` & `ipv4.rs`):**
  1. Define `PacketMeta` (`#[derive(Copy, Clone, Debug, PartialEq, Eq)]`) and `ParseError` with manual `Display + std::error::Error`.
  2. Write `parse_eth_ipv4(frame: &[u8]) -> Result<(Ipv4Meta, &[u8]), ParseError>`:
     - Handle Ethernet II (14B) + optional single/QinQ 802.1Q VLAN tags (`0x8100`/`0x88a8`) using bounded loop (max 2 tags!).
     - Validate IPv4 `version == 4`, `ihl >= 5`, `total_len >= ihl * 4`, and `checked_sub`/clamping against `caplen` (handle truncated snaplen!).
     - Detect IP fragment (`frag_offset != 0`) without panicking.
  3. Write a 40-line classic `.pcap` reader in a `examples/pcap_dump.rs` binary (24B global header magic endianness detection + 16B record loop) and run against a test `.pcap` (`-F pcap`).
- **Day-1 Gate:** `cargo clippy --workspace` clean (0 warnings), unit tests cover truncated frames (0..13 bytes), VLAN tags, `ihl < 5`, and `total_len > frame.len()`.

### Day 2: Lifetimes, Traits, Bitwise/Checked Math & Encoding -> `nc-parse` (TCP/UDP/DNS) + `nc-store` Codecs
- **Morning (2–3h) — Concept & Reading:** Brown Rust Book Ch. 10 (Generics, Traits, Lifetimes). Study signed-to-unsigned zigzag `(n << 1) ^ (n >> 63)` in `i64 -> u64` and `wrapping_sub` for 32-bit TCP sequence math.
- **Afternoon (4h) — Coding Exercise 2 (`nc-parse` L4/L7 + `nc-store/src/codec.rs` + `proptest`):**
  1. Finish TCP & UDP parsing (`split_first_chunk::<20>()` for TCP, validate `data_offset >= 5`, compute `payload_len` safely with `saturating_sub`/`checked_sub`).
  2. Implement `parse_dns_question<'a>(udp_payload: &'a [u8]) -> Result<DnsView<'a>, ParseError>` returning a lifetime-borrowed slice for the first QNAME without allocating a `String`, guarding compression pointers (`0xC0`) with a hard `max_jumps = 8` counter + strictly decreasing/visited-offset check so cyclic pointers cannot infinite-loop!
  3. Implement `encode_zigzag_varint(vals: &[i64], out: &mut Vec<u8>)` + `decode_zigzag_varint` + delta-of-delta timestamp encoder (`t0`, `d1`, `dod_i`) in `nc-store`.
  4. Add `proptest 1.12.0` tests: (a) arbitrary `Vec<u8>` bytes into `parse_packet` **never panic**; (b) differential test vs `etherparse 0.21.1` on valid packets; (c) arbitrary `Vec<u64>` monotonic/jittery timestamps round-trip losslessly through delta-of-delta + zigzag varint!
- **Day-2 Gate:** `cargo test` passes 1,000+ `proptest` cases in <2s; parser parses Ethernet/VLAN/IPv4/TCP/UDP/DNS with zero heap allocations.

### Day 3: `Send`/`Sync`, `UnsafeCell`, `MaybeUninit`, Atomics & `loom` -> `nc-ring` SPSC Prototype
- **Morning (3h) — Concept & Reading:** Mara Bos *Rust Atomics and Locks* Ch. 1–3 (`UnsafeCell`, `Acquire`/`Release`, why `SeqCst` isn't needed for SPSC) + Rustonomicon *Uninitialized Memory (`MaybeUninit`)* & *Send/Sync*.
- **Afternoon (4h) — Coding Exercise 3 (`crates/nc-ring`):**
  1. Implement `Ring<T>` with `#[repr(align(64))] struct CachePadded<T>(T);`, `Box<[UnsafeCell<MaybeUninit<T>>]>`, power-of-two capacity mask, `unsafe impl<T: Send> Sync for Ring<T> {}`.
  2. Split `Ring::with_capacity_pow2(cap)` into `(Producer<T>, Consumer<T>)` (`Send`, `!Sync`, `!Clone`), plus `Drop for Ring<T>` draining unpopped initialized slots.
  3. Add `#[cfg(loom)]` module aliasing (`loom::sync::atomic::AtomicUsize`, `loom::cell::UnsafeCell`, `loom::sync::Arc`) and write a `loom::model` test with `cap = 2`, 1 producer thread pushing `[1, 2, 3, 4]` with wraparound/full retries, and 1 consumer popping and verifying exact FIFO order.
  4. Run native 10M-item two-thread stress test (`std::thread::scope`) + Miri check (`cargo +nightly miri test -p nc-ring --target x86_64-unknown-linux-gnu` if nightly/Miri is configured, or mark as Checkpoint).
- **Day-3 Gate:** `loom` explores all interleavings cleanly with 0 data races/leaks, `Producer`/`Consumer` rejects `.clone()` or cross-thread `&Producer` sharing at compile time (`compile_fail` doctest!).

---

## H. Challenges & Tightening for `about.md` Sections 17, 18, and 19

Comparing [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) against Rust `1.97.1`, verified December 2026 crate behavior, and your Windows + WSL2 setup reveals concrete flaws that will stall execution if left untouched:

### 1. Challenges to Section 17 ([Repository structure](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L637-L677))
- **Missing `crates/nc-types` shared leaf crate:** `about.md` lists `nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`, `nc-capture`, `nc-server`, `nc-cli`, but every downstream crate needs `PacketMeta`, `FlowKey`, `TcpFlags`, `Bucket`, and `Incident`. Without `nc-types`, `nc-store` and `nc-flow` end up depending on `nc-parse` (or duplicating structs). Add `crates/nc-types` with zero dependencies.
- **Top-level `benches/` and `fuzz/` fail inside a virtual Cargo workspace:** In [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L667-L668), `benches/` and `fuzz/` sit at the workspace root alongside `crates/*`. A virtual workspace `[workspace]` has no root `[package]`, so Cargo ignores or rejects root `benches/`. Fix: place Criterion benchmarks inside `crates/nc-cli/benches/` (or per-crate `crates/nc-parse/benches/`, `crates/nc-store/benches/`), and explicitly `exclude = ["fuzz"]` in the root `Cargo.toml` so `cargo test --workspace` doesn't crash on Windows trying to build `libfuzzer-sys`.

### 2. Challenges to Section 18 ([Day-1 setup](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L681-L723))
- **Outdated `Cargo.toml` settings (`resolver = "2"`, `debug = true`, missing workspace lints/deps):**
  - Replace `resolver = "2"` ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L705)) with `resolver = "3"`, `edition = "2024"`, `rust-version = "1.97"`, `[workspace.dependencies]`, and `[workspace.lints]`.
  - Use Rust 1.97.0's `build.warnings = "deny"` / `CARGO_BUILD_WARNINGS=deny` in CI instead of `RUSTFLAGS="-Dwarnings"` (avoids busting incremental caches).
  - Change `debug = true` ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L712)) to `debug = "line-tables-only"` so release binaries keep symbols for profiling/panics without multi-hundred-MB DWARF bloat.
- **`cargo install cargo-criterion` is unnecessary ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L689)):** `cargo-criterion` is dormant/alpha. Drop it and invoke standard `cargo bench` with `criterion 0.8.2`.
- **`rustup component add clippy rustfmt miri --toolchain nightly` ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L688)) fails on Miri:** Miri requires the **`rust-src`** component (`rustup component add miri rust-src --toolchain nightly`), and `clippy`/`rustfmt` belong on `stable`, not `nightly`.
- **No Windows vs WSL2 split guidance:** Running `cargo-fuzz` on Windows MSVC or inside `/mnt/d/...` via WSL2 9P causes linker errors or 5–10x corpus slowdowns. Pin `cargo-fuzz` + `libpcap-dev` live capture strictly inside WSL2 `ext4` (`D:\wsl`).
- **API & Crate bugs embedded in earlier sections of `about.md`:**
  - `capture.next()` ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L245)) does not compile on `pcap 2.x`; it was renamed to **`capture.next_packet()`**.
  - "`ahash` or `fxhash`" ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L442)): `fxhash`/`rustc-hash` has **no HashDoS protection**. Under a SYN flood with crafted 5-tuples, `fxhash` collapses to $O(n^2)$ probes. Require **`ahash 0.8.16`** (or `foldhash 0.2.0`).
  - Writing only a classic `.pcap` reader ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L218)) fails on modern Wireshark/tshark captures, which default to **`.pcapng`**. Keep a 40-line classic reader for Day-1 learning, then use **`pcap-file 3.0.0`** for production replay (`.pcap` + `.pcapng`).
  - `memmap2` ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L522)) carries `unsafe` truncation UB and Windows file-delete locking—start with positional reads (`read_at` / `seek_read`) first.
  - "`axum` ... or `tokio-tungstenite`" ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L581)): `axum 0.8.9` with `features = ["ws"]` natively embeds WebSockets (`Message::Binary(Bytes)`), making standalone `tokio-tungstenite` redundant.
  - Section 9 `Ring<T>` sketch ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L278-L335)) lacks `Drop` and lacks the `Producer`/`Consumer` split—as written, sharing `Arc<Ring<T>>` permits two threads to call `try_push`, causing immediate UB.

### 3. Challenges to Section 19 ([Day-by-day execution plan](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L727-L781))
- **Unrealistic Week 1–2 compression for a Rust newcomer:** Days 1–7 stack a full 5-protocol parser + `proptest` + `cargo-fuzz` + an `unsafe` SPSC ring buffer + `loom` + `Miri` + 100M stress test + replay CLI. Meanwhile, Rule 3 ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L997)) promises an end-to-end vertical slice by **Day 14**, yet `nc-server` and UI don't start until Day 15!
- **Tightened Schedule Recommendation:**
  - **Path A (4-Week Tight Track — only if D24 confirms intermediate Rust):**
    - *Days 1–3:* Bootcamp (Section G) delivering `nc-parse` + `proptest` + `nc-ring` + `loom`.
    - *Days 4–6:* Finish `nc-ring` Miri/stress, `nc-capture` (`pcap-file` + `pcap::next_packet`), and `nc-flow` (`ahash`).
    - *Days 7–11:* `nc-store` (blocks, delta-of-delta/RLE/dict, CRC32 + `lz4_flex`, sparse index, 1ms aggregates).
    - *Days 12–14 (Vertical Slice Checkpoint!):* Minimal `nc-server` (`axum` `/api/status`, `/api/buckets`) + bare Canvas2D scrubbable chart replaying a real `.pcapng` end-to-end!
    - *Days 15–21:* Full UI (inspector, filters, packet table), live `pcap` mode + WebSocket, `nc-detect` (SYN flood, RST storm, retransmit spike).
    - *Days 22–28:* Criterion benchmarks, `cargo-fuzz` soak in WSL2, scapy/`tc netem` demo, GIF, README, `v0.1.0`.
  - **Path B (6-Week Realistic Track — if D24 shows <100h Rust):** Stretch Week 1–2 across 3 weeks, keep `rtrb 0.4.1` temporarily behind `nc-ring`'s trait/wrapper during Week 1 so `nc-store` and the Day-14 vertical slice aren't blocked by `loom` debugging, then swap in your hand-written `Ring<T>` once verified!

---

## I. Hot-Path Performance & Safety Patterns for NetChronos

1. **Zero-Allocation Hot Path (`capture -> nc-ring -> writer`):**
   - `RawSlot` is `#[repr(C)]` or `#[repr(align(64))]` (~192 bytes: `ts_us: u64`, `wire_len: u32`, `cap_len: u16`, `_pad: u16`, `data: [u8; 128]`). Preallocated once inside `nc-ring`'s `Box<[UnsafeCell<MaybeUninit<RawSlot>>]>`.
   - Start with `try_push(slot)` / `try_pop() -> Option<RawSlot>` (192-byte memcpy in L1/L2 cache takes nanoseconds and keeps `unsafe` minimal). Only move to `claim()` / `publish()` `&mut RawSlot` zero-copy slot handoff *after* Criterion shows `try_push` is an actual bottleneck.
2. **Thread & Runtime Isolation:**
   - **OS Thread 1 (`nc-capture`):** Tight synchronous `pcap` `next_packet()` loop (never touches Tokio, never allocates, drops + increments `AtomicU64` on full ring).
   - **OS Thread 2 (`nc-writer`):** Tight synchronous loop popping from `Consumer<RawSlot>`, parsing via `nc-parse`, updating `FlowTable` + `1ms` aggregates + `nc-detect`, building 65,536-packet columnar blocks, compressing via `lz4_flex`, and flushing to disk. Pushes finished 1ms/10ms bucket summaries to a bounded `tokio::sync::broadcast` (or `try_send` channel) — **never awaits**, so slow WebSocket browsers drop WS frames rather than stalling disk writes or packet capture.
   - **Tokio Multi-Thread Runtime (`nc-server`):** Serves static UI, binary HTTP queries (offloading synchronous segment reads to `tokio::task::spawn_blocking`), and `/ws/live`.
3. **Positional Segment Reads Over `memmap2` for v1:**
   - Use `std::os::unix::fs::FileExt::read_exact_at` (Linux/WSL2) and `std::os::windows::fs::FileExt::seek_read` (Windows) wrapped in a 15-line `read_exact_at_offset(&file, offset, &mut buf)` helper. Safe (`0 unsafe`), thread-safe (`&File` without `&mut` cursor!), and never prevents deleting rotated segment files on Windows.

---

## J. Verification & CI Pipeline Architecture

| Check | Command / Environment | Target Crate(s) | Pass Condition |
|---|---|---|---|
| **Formatting & Strict Lints** | `cargo fmt --check` + `CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --all-targets` | Entire workspace (Win + WSL2) | 0 warnings, `unsafe_code = "deny"` enforced everywhere except `nc-ring` |
| **Unit, Integration & `proptest`** | `cargo test --workspace` | All `crates/*` | 100% pass; `nc-parse` tested differentially against `etherparse 0.21.1` + `tshark` golden fixtures |
| **`loom` Memory-Model Exhaustion** | `RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release` | `crates/nc-ring` | Exhaustive interleaving check (`LOOM_MAX_BRANCHES=10000` bound if needed), 0 race/leak/assert failures |
| **`Miri` Undefined Behavior Check** | `cargo +nightly miri test -p nc-ring --target x86_64-unknown-linux-gnu` | `crates/nc-ring`, `nc-parse` | 0 Stacked/Tree Borrows violations, 0 uninit reads, 0 leaks |
| **`cargo-fuzz` Continuous Fuzzing** | `cargo +nightly fuzz run parse_packet -- -max_total_time=3600` (inside WSL2 `ext4`, NOT `/mnt/d/`) | `fuzz/` (excluded from workspace) | Hours-long soak on malformed Eth/VLAN/IPv4/TCP/UDP/DNS inputs, 0 panics/OOMs |
| **Statistical Microbenchmarks** | `cargo bench --workspace` (`criterion 0.8.2`) | `nc-parse`, `nc-ring` (vs `rtrb`), `nc-store` | Median + MAD recorded with hardware specs & reproducible dataset command |

---

## K. Open Questions & Pre-Build Checkpoints (Pending D24)

1. **D24 Rust Proficiency Calibration:** Confirm builder's actual Rust baseline (0h vs 50h+ vs 200h+) to choose between Path A (4-week + 3-day Bootcamp) and Path B (6-week with `rtrb` early bridge).
2. **Primary Live-Capture OS for Demo:** Confirm whether live capture & `tc netem` demo runs inside **WSL2 Ubuntu-22.04** (using `veth` / loopback + `libpcap-dev`, zero Npcap SDK hassle—recommended) or native **Windows 11** (requires installing Npcap + Npcap SDK and setting `LIB`). Note that WSL2's default virtual NIC only sees WSL2-local/NAT traffic unless mirrored networking or a local `veth` pair + Python `scapy` generator runs inside WSL2—which works cleanly for NetChronos's demo script!
3. **`D:\DEV Tools\Rust` Toolchain Components:** Confirm whether `rust-src` and a `nightly` toolchain are already present on `D:\` (without modifying `C:\`), or whether `Miri`/`cargo-fuzz` run strictly inside the WSL2 toolchain in `D:\wsl`.

---

## 5.1 Verify (Top 10 Claims with Retrieved URLs & Versions)

1. **Rust `1.97.0` / `1.97.1` features (`build.warnings`, v0 symbol mangling, LLVM fix):** Rust `1.97.0` (July 9, 2026) enabled v0 symbol mangling by default and stabilized Cargo's `build.warnings` (`CARGO_BUILD_WARNINGS=deny`) and `resolver.lockfile-path`; Rust `1.97.1` (July 16, 2026) fixed an LLVM miscompilation regression.
   - Retrieved refs: [blog.rust-lang.org](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQEhX5Mu2gYrx3gh0Sz1AMnhos49dqP2WQD5Ze7fo5--hxpOH-B1Fw5TGzTLNbZ1O4wSo4Ywoi3rp7edcc3vj6bEhhdMHxaJYF9FgWbocfbfGisY1v07XCI689tSKLrIGU6L89oLTaQ6), [releases.rs](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQFF8eP873a5FokqndFpky55yqqehvSvSmo4uj6LnbOsM8N2m7c3nLzaNIE_l-CMKCHeI9-NMzbW32rCLEU-JYS0jQqeOdb2O9wd68lxufmyH3krR_G8)
2. **Edition `2024` & Cargo `resolver = "3"`:** Edition `2024` (Rust `1.85.0`) defaults to `resolver = "3"`, enabling MSRV-aware dependency resolution (`fallback` against `rust-version`); virtual workspaces require setting `resolver = "3"` explicitly.
   - Retrieved refs: [doc.rust-lang.org/cargo/reference/workspaces.html](https://doc.rust-lang.org/cargo/reference/workspaces.html), [blog.rust-lang.org (1.85 / 2024)](https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQF8ywNCB8B6Pzjla_nYV3OIFHQF8vSjgkn7Nf3eJhso0aTmM9ZY6Lq_3804B83QxraRJKx-LMQju-rpeqLWKuKU_15xHHSAAELJ-3jozIbPdoXP4h7yOkYTCHXE39aHD9EzKsC-OL9lzg==)
3. **`pcap` `2.5.0` & `next_packet()` API:** Latest crate version is `2.5.0` (MIT); `Capture::next()` was renamed to `Capture::next_packet()` in 2.x to avoid `Iterator::next()` confusion.
   - Retrieved refs: [crates.io/crates/pcap](https://crates.io/crates/pcap), [docs.rs/pcap/latest/pcap/](https://docs.rs/pcap/latest/pcap/)
4. **`pcap-file` `3.0.0`:** Pure Rust parser/reader/writer for both legacy `.pcap` and `.pcapng` (`PcapReader`, `PcapNgReader`), version `3.0.0` (Nov 2026).
   - Retrieved refs: [crates.io/crates/pcap-file](https://crates.io/crates/pcap-file), [docs.rs/pcap-file/latest/pcap_file/](https://docs.rs/pcap-file/latest/pcap_file/)
5. **`etherparse` `0.21.1` vs `smoltcp` `0.14.0`:** `etherparse` `0.21.1` (MIT OR Apache-2.0) supports Ethernet II, single/double 802.1Q VLAN (`SingleVlanHeader`, `DoubleVlanSlice`), IPv4/IPv6, TCP/UDP, ICMP—but not DNS; `smoltcp` `0.14.0` (`0BSD`) `wire` module parses Ethernet/IPv4/TCP via `new_checked()` but does **not** natively support 802.1Q VLAN tags.
   - Retrieved refs: [crates.io/crates/etherparse](https://crates.io/crates/etherparse), [docs.rs/etherparse/latest/etherparse/](https://docs.rs/etherparse/latest/etherparse/), [docs.rs/smoltcp/latest/smoltcp/](https://docs.rs/smoltcp/latest/smoltcp/)
6. **`tokio` `1.54.2` & `axum` `0.8.9`:** `tokio` `1.54.2` (Dec 11, 2026; MIT; MSRV `1.85.0`) supersedes yanked `1.54.0`; `axum` `0.8.9` (Apr 14, 2026; MIT; MSRV `1.80.0`) includes native WebSockets (`Message::Binary(Bytes)`) via feature `"ws"`, avoiding standalone `tokio-tungstenite` (`0.30.0`).
   - Retrieved refs: [crates.io/crates/tokio](https://crates.io/crates/tokio), [docs.rs/crate/axum/latest](https://docs.rs/crate/axum/latest)
7. **`zerocopy` `0.8.66` vs `bytemuck` `1.25.2` & `nom` `8.0.0`:** `zerocopy` `0.8.66` (`FromBytes`, `KnownLayout`, `Immutable`, `Unaligned`, MSRV `1.56.0`) handles DSTs and unaligned conversions cleanly; `bytemuck` `1.25.2` (Jul 19, 2026) targets `Pod`/`Zeroable`; `nom` `8.0.0` (Jan 2025) refactored around a `Parser` trait and unified `Input` trait.
   - Retrieved refs: [crates.io/crates/zerocopy](https://crates.io/crates/zerocopy), [docs.rs/crate/bytemuck/latest](https://docs.rs/crate/bytemuck/latest), [docs.rs/crate/nom/latest](https://docs.rs/crate/nom/latest)
8. **`memmap2` `0.9.12` safety contract:** `Mmap::map` is `unsafe` because out-of-process or concurrent file truncation/modification causes `SIGBUS` or undefined behavior.
   - Retrieved refs: [docs.rs/crate/memmap2/latest](https://docs.rs/crate/memmap2/latest)
9. **`ahash` `0.8.16` vs `foldhash` `0.2.0` vs `rustc-hash`:** `ahash` `0.8.16` (Dec 2026; MIT OR Apache-2.0) provides hardware AES-NI speed with randomized keyed HashDoS resistance; `foldhash` `0.2.0` offers minimal ad-hoc DoS resistance; `rustc-hash` (`FxHash`) offers zero HashDoS resistance on untrusted traffic.
   - Retrieved refs: [crates.io/crates/ahash](https://crates.io/crates/ahash), [crates.io/crates/foldhash](https://crates.io/crates/foldhash)
10. **Storage & Verification Crates (`lz4_flex 0.14.2`, `zstd 0.14.5`, `crc32fast 1.5.6`, `rtrb 0.4.1`, `crossbeam 0.8.5`, `criterion 0.8.2`, `proptest 1.12.0`, `loom 0.7.3`, `thiserror 2.0.21`):** `lz4_flex` is pure Rust (~2–3+ GB/s decompression vs `zstd`'s ~0.8–1.2 GB/s C-FFI); `criterion 0.8.2` runs via `cargo bench` while `cargo-criterion` is dormant; `slice::split_first_chunk` (1.77) and `slice::split_at_checked` (1.80) eliminate bounds checks safely.
    - Retrieved refs: [docs.rs/crate/lz4_flex/latest](https://docs.rs/crate/lz4_flex/latest), [crates.io/crates/zstd](https://crates.io/crates/zstd), [docs.rs/crate/crc32fast/latest](https://docs.rs/crate/crc32fast/latest), [docs.rs/rtrb/latest/rtrb/](https://docs.rs/rtrb/latest/rtrb/), [crates.io/crates/criterion](https://crates.io/crates/criterion), [crates.io/crates/proptest](https://crates.io/crates/proptest), [crates.io/crates/loom](https://crates.io/crates/loom), [crates.io/crates/thiserror](https://crates.io/crates/thiserror), [doc.rust-lang.org/std/primitive.slice.html#method.split_first_chunk](https://doc.rust-lang.org/std/primitive.slice.html#method.split_first_chunk)

---

## 5.2 Red-Team (10 Objections & Mitigations)

1. **"Writing an `unsafe` SPSC ring buffer in Week 1 will stall the entire project with UB or `loom` debugging."**
   - *Mitigation:* Follow the Bootcamp Day-3 deliverable cleanly (bounded capacity + `Producer`/`Consumer` split + `Drop`) and keep **`rtrb 0.4.1`** in `[dev-dependencies]` as a plug-compatible reference implementation. If `nc-ring` exceeds its 2-day timebox (Rule 7 in `about.md`), run Week 2 on `rtrb` and return to verify `nc-ring` with `loom`/`Miri` without blocking the vertical slice.
2. **"Why not just use `etherparse` in production `nc-parse`? Hand-rolling parsers risks subtle RFC bugs."**
   - *Mitigation:* `etherparse` doesn't parse DNS (`about.md` v1 scope includes DNS QNAME/RCODE), and NetChronos's core hiring signal is safe, bounds-checked untrusted-input parsing. We defeat RFC bugs by keeping **`etherparse 0.21.1` as a differential test oracle** inside `nc-parse`'s test suite plus `tshark` golden tests + `cargo-fuzz` + `proptest`.
3. **"`cargo-fuzz` won't build on Windows (`rustc 1.97.1` MSVC), and running it in WSL2 `/mnt/d/` will crawl."**
   - *Mitigation:* Run `cargo-fuzz` strictly inside WSL2 Ubuntu `ext4` (`~/work/netchronos` inside `D:\wsl`), never across the `/mnt/d/` 9P mount. Keep Windows native Rust (`D:\DEV Tools\Rust`) for fast daily iteration, `clippy`, and browser UI work.
4. **"Adding `crates/nc-types` and workspace lints makes Day-1 setup heavier."**
   - *Mitigation:* `nc-types` is 150 lines of `Copy` structs with zero dependencies—it *prevents* circular dependency refactors in Week 2 when `nc-flow`, `nc-store`, `nc-detect`, and `nc-server` all share `PacketMeta`, `Bucket`, and `Incident`.
5. **"Using `ahash` instead of `std`'s `SipHash` or `fxhash` introduces non-deterministic iteration or extra crate overhead."**
   - *Mitigation:* `std` `SipHash` is ~2–4x slower on small integer/5-tuple keys, while `fxhash` fails catastrophically under crafted SYN-flood collision attacks. `ahash 0.8.16` uses AES-NI on your Intel i5-13420H with per-map randomized keys—both fast *and* HashDoS-safe. Flow export sorting uses explicit top-K heaps, never map iteration order.
6. **"Skipping `memmap2` leaves read performance on the table."**
   - *Mitigation:* For NetChronos's block-based queries, reading a single compressed 65k-packet block (~200–500 KB) sequentially via positional `read_exact_at` / `seek_read` hits OS page cache identically to `mmap`, without `unsafe { Mmap::map }` truncation UB or Windows `DeleteFile` locks when rotating segments. Benchmark `memmap2 0.9.12` on Linux read-only sealed segments only after core queries ship.
7. **"Hand-written `nc-parse` without `unsafe` will lose to C/`etherparse` due to bounds checks."**
   - *Mitigation:* Using Rust `1.77+` `slice::split_first_chunk::<N>()` and Rust `1.80+` `slice::split_at_checked()` proves slice lengths statically once per header, allowing LLVM to eliminate inner field bounds checks completely—verified directly via `criterion 0.8.2`.
8. **"`loom 0.7.3` state explosion will hang on realistic ring capacities (e.g., 4096 slots)."**
   - *Mitigation:* Never run `loom` on `cap = 4096`. `loom` exhaustively checks logical interleavings and wraparound invariants using `cap = 2` or `cap = 4` (which already exercises full/empty/wraparound races!). Use `100M` native multi-threaded stress tests + `Miri` for large capacities.
9. **"Building `zstd` (`libzstd` C FFI) on Windows MSVC could waste half a day on `cc`/C toolchain issues."**
   - *Mitigation:* Make **`lz4_flex 0.14.2`** (pure Rust, zero C deps) the default v1 block compressor, and put `zstd 0.14.5` behind an optional Cargo feature `--features zstd` strictly for the ablation benchmark table.
10. **"A 4-week plan assumes high Rust fluency; if D24 reveals Rust is brand new, Week 1 will collapse."**
    - *Mitigation:* Gate Week 1 entry on D24 + the Section G 3-day Bootcamp, and explicitly adopt Path B (6 weeks, `rtrb` bridge in Week 1, vertical slice by Week 3) if Rust fluency is <100h—never sacrifice tests, benchmarks, or README polish (Rule 8 & `about.md` Section 19).

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-D06-01: Workspace Layout, Edition 2024 & `nc-types` Leaf Crate
- **Decision:** Use a virtual Cargo workspace with `edition = "2024"`, `resolver = "3"`, `rust-version = "1.97"`, centralized `[workspace.dependencies]` + `[workspace.lints]` (`unsafe_code = "deny"`), `build.warnings = "deny"` (Rust 1.97.0+), `exclude = ["fuzz"]`, and a zero-dependency `crates/nc-types` crate.
- **Rationale:** Prevents cyclic dependencies across `nc-parse`/`nc-flow`/`nc-store`/`nc-detect`/`nc-server`, keeps `fuzz/` cleanly isolated for WSL2 `libFuzzer`, and prevents `RUSTFLAGS="-Dwarnings"` from busting incremental build caches.

### ADR-D06-02: Hand-Written Safe Zero-Copy `nc-parse` + `etherparse` Test Oracle
- **Decision:** Build `nc-parse` from scratch with zero `unsafe` using `split_first_chunk`, `split_at_checked`, and `from_be_bytes` (avoiding `nom`, `smoltcp`, `bytemuck`, `zerocopy`), while using `etherparse 0.21.1` + `tshark` + `proptest 1.12.0` + `cargo-fuzz` as verification oracles.
- **Rationale:** `smoltcp::wire` lacks 802.1Q VLAN tags; `etherparse` lacks DNS; `nom` adds combinator bloat for fixed binary headers. Safe slice splitting compiles without bounds checks and provides high systems-engineering signal.

### ADR-D06-03: Hand-Written `nc-ring` with `(Producer, Consumer)` Split + `Drop`, Benchmarked vs `rtrb`
- **Decision:** Implement `nc-ring` from scratch using `CachePadded<AtomicUsize>` (`#[repr(align(64))]`), `Box<[UnsafeCell<MaybeUninit<T>>]>`, `Acquire`/`Release`, mandatory `Drop` cleanup, and non-`Clone`/non-`Sync` `(Producer<T>, Consumer<T>)` handles, verified with `loom 0.7.3` + `Miri` and benchmarked against `rtrb 0.4.1` (`crossbeam` rejected as MPMC overkill).
- **Rationale:** Fixes the soundness gap in `about.md` Section 9 (`Arc<Ring<T>>` allowing concurrent pushes), builds lock-free mastery, and preserves `rtrb` as a calibrated baseline/fallback.

### ADR-D06-04: Pure-Rust `lz4_flex` Default Compression + Positional Reads Before `memmap2`
- **Decision:** Default `nc-store` to hand-written columnar codecs + `crc32fast 1.5.6` + `lz4_flex 0.14.2` (with `zstd 0.14.5` gated behind a feature flag for ablation), reading blocks via safe positional file I/O (`read_exact_at`/`seek_read`) before any optional `memmap2 0.9.12` optimization.
- **Rationale:** Eliminates C-toolchain friction on Windows MSVC, avoids `Mmap::map` truncation UB and Windows file-locking bugs during segment rotation, and prioritizes ~2–3 GB/s decompression for snappy timeline scrubbing.

### ADR-D06-05: `ahash 0.8.16` for Flow Table & `axum 0.8.9` (`ws`) Isolated from Capture/Writer Threads
- **Decision:** Use `ahash 0.8.16` (not `fxhash`) for `nc-flow`'s 5-tuple table, and `tokio 1.54.2` + `axum 0.8.9` (`features = ["ws"]`, dropping `tokio-tungstenite`) strictly on a dedicated async runtime decoupled from synchronous `nc-capture`/`nc-writer` OS threads.
- **Rationale:** Protects `nc-flow` from HashDoS under SYN floods, uses built-in `axum` binary WebSocket frames (`bytes::Bytes`), and prevents slow browser clients from stalling live packet capture (`pcap 2.5.0` `next_packet()`).

### ADR-D06-06: Dual-OS Verification Split (Windows Native + WSL2 `ext4`)
- **Decision:** Use Windows 11 (`D:\DEV Tools\Rust`, `rustc 1.97.1`) for daily workspace builds, `clippy`, `criterion 0.8.2` (`cargo bench`), and browser UI dev; use WSL2 Ubuntu-22.04 (`D:\wsl` native `ext4`, never `/mnt/d/`) for `cargo-fuzz`, `libpcap-dev` live capture, and `tc netem`/`scapy` demos; run `Miri` targeting `x86_64-unknown-linux-gnu`.
- **Rationale:** Avoids `libFuzzer` Windows MSVC linker errors and 9P filesystem bottlenecks while keeping UI/localhost debugging fast and reliable.
