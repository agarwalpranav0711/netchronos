# NetChronos Engineering & Interview Notes

This document logs **real bugs caught by tools during development** (`loom`, `Miri`, `cargo-fuzz`, differential tests, Chromium CDP screenshots) and grounded answers to systems-engineering questions backed by NetChronos's actual implementation and measured numbers.

---

## 1. Real Bugs Caught & Fixed During Development

### 1.1 Unwind Leak Inside `nc-ring` SPSC Drop (`Miri` — Day 5)
- **Symptom:** Running `panicking_element_drop_does_not_leak_backing_slice_or_double_drop` under `cargo +nightly miri test -p nc-ring` reported leaked heap/Arc allocations when a slot's `Drop::drop` panicked mid-cleanup inside `RingInner::drop`.
- **Root Cause:** `RingInner::drop` iterated `[tail, head)` calling `ptr::drop_in_place` inline before reconstructing `Box::from_raw` to free the backing slice buffer (`Box<[UnsafeCell<MaybeUninit<T>>]>`). When `T::drop` unwound, the backing buffer `Box::from_raw` never ran, leaking the ring allocation; constructing a `&mut` slice inside cleanup also triggered Stacked Borrows provenance care.
- **How Found:** `cargo +nightly miri test -p nc-ring` with `-Zmiri-strict-provenance` + explicit panic-in-`Drop` unit test.
- **Fix:** Extracted a RAII `DrainRemaining<'a, T>` guard around `RingInner::drop` that advances `tail` **before** each `drop_in_place` and frees the backing slice unconditionally inside the outer guard's `Drop` via `ptr::slice_from_raw_parts_mut`, ensuring neither double-drops nor buffer leaks occur across unwinding panics.

### 1.2 Epoch-Aligned `from` Query Skipping Bucket Zero (`curl` & `NCB1` Parity Test — Day 6)
- **Symptom:** Querying `GET /api/v1/buckets?from=<first_pkt_ts_us>&to=<max>` on an unaligned mid-second timestamp (`ts_us % 1_000_000 != 0`) dropped the very first `1 s` bucket (`bucket.ts_us == floor(ts_us / 1_000_000) * 1_000_000`), causing the sum of returned buckets to mismatch `status.parsed`.
- **Root Cause:** Rollup buckets are aligned to epoch grid boundaries (`floor(ts_us / res_us) * res_us`), so `bucket.ts_us < first_pkt_ts_us`. Filtering by `bucket.ts_us >= from` excluded the partial leading bucket containing `[from, bucket_end)`.
- **How Found:** Day-6 `ncb1` bucket-sum parity test comparing `/api/v1/buckets` sums against `status.parsed`.
- **Fix:** Aligned query `from` down to `(from / res_us) * res_us` (matching bucket start-timestamp semantics) and locked it in with unit and `NCP1`/`NCB1` boundary tests.

### 1.3 `FlowHot` `ooo_delta` Timing & Asymmetric `SYN-ACK` Retransmission (`D04` Vectors — Day 8)
- **Symptom:** In scripted TCP test `D04` Test 3 (out-of-order segment arriving `500 µs` after a higher sequence) and bidirectional handshake tests, out-of-order packets were misclassified or missed, and duplicate `SYN-ACK`s behaved asymmetrically.
- **Root Cause:** `max_seq_ts_us` was updated before computing `ooo_delta = ts_us.saturating_sub(dir.max_seq_ts_us)`, collapsing `ooo_delta` to `0` on sequential updates, and pure `SYN-ACK` packets with `payload_len == 0` needed `SEG.LEN = payload + SYN + FIN` (`1`) so repeated `SYN-ACK`s matched the retransmission cascade.
- **How Found:** Scripted `D04` TCP sequences + `tshark 3.6.2` parity check (`[3, 1, 1, 1, 2, 2]` across `retx`, `fast_retx`, `spurious`, `ooo`, `dup_ack`, `keep_alive`).
- **Fix:** Computed `ooo_delta` against prior `max_seq_ts_us` before advancing high-water marks and unified `SYN`/`FIN` into `SEG.LEN` per RFC 1982 wraparound helpers (`d = b.wrapping_sub(a); d > 0 && d < 0x8000_0000`).

### 1.4 Synthetic `/export.pcap` Wire Length Clamping (`tshark` Parity — Day 12)
- **Symptom:** Opening a synthetic header-only file from `/api/v1/export.pcap` caused `nc-parse` (and `tshark`) to report malformed length warnings on packets reconstructed from stored columns.
- **Root Cause:** `pcap_export.rs` reconstructed a minimal 20B IPv4 header + 20B TCP / 8B UDP header (`incl_len`), but wrote stored `ip_total_len` exceeding `wire_len - l2_len` or mismatching `udp_len` relative to synthetic `orig_len` clamps.
- **How Found:** Integration round-trip test feeding exported `.pcap` bytes back through `PcapReader -> nc_parse::parse_packet` + `tshark` CLI verification (`100/100` packets).
- **Fix:** Clamped synthetic `ip_tot` and `udp_len` consistently against `orig_len - l2_len` while documenting in [limitations.md](limitations.md) that `/export.pcap` is synthetic headers-only (zeroed MACs/checksums).

### 1.5 Unsorted Synthetic Demo Timestamps + `delta_t = 0` (`nc-app` `demo.rs` — Day 22)
- **Symptom:** `demo_generator_triggers_all_four_incident_kinds` detected `Microburst`, `SynFlood`, and `RstStorm`, but reported `0` `RetransmitSpike` incidents even though 40 repeated-`seq` bulk segments were written per second during `t = +44..49 s`.
- **Root Cause:** Packets inside each 1-second loop were appended out of chronological timestamp order (`calm` handshakes up to `+829 ms`, followed by `bulk` starting at `+2 ms`, followed by `retx` at `+40 ms`), AND `ip_tot` was written as `60 B` (`20 B` payload) while only setting `.pcap` `wire_len = 1454`. First, `nc-parse` rightly stripped Ethernet padding via `ip_tot` (`payload_len = 20 B`, below the `32 KiB` activity floor); second, `PcapReader`'s monotonic timestamp clamp snapped every `retx` timestamp up to `+938 ms` (`delta_t = 0 µs < 3 ms`), classifying all retransmissions as `OutOfOrder` (`OOO`) instead of `Retransmit`!
- **How Found:** Automated Day-22 unit test `demo_generator_triggers_all_four_incident_kinds_with_zero_malformed`.
- **Fix:** Sorted each second's frames chronologically before `.pcap` encoding and set explicit `ip_tot = 40 + 1400` on snaplen-trimmed (`74 B`) bulk data segments.

---

## 2. Systems Interview Q&A (Grounded in NetChronos)

### Q1 (`D07`): Why build a custom SPSC ring (`nc-ring`) instead of using `Mutex<VecDeque>` or Crossbeam? Why `#[repr(align(128))]` and `Acquire`/`Release` instead of `SeqCst`?
- **Wait-free hot path:** A single-producer / single-consumer ring needs zero locks, zero CAS loops, and zero `SeqCst` fences on `x86_64`/`aarch64` — only `Acquire` loads and `Release` stores on monotonic `usize` `head`/`tail` indices (`& (cap - 1)` mask).
- **`128 B` spatial prefetcher padding:** Modern Intel cores (`i5-13420H` included) prefetch adjacent 64-byte cache lines into 128-byte pairs. Padding immutable metadata, `head`, and `tail` on `128 B` boundaries prevents false sharing between producer writes to `head` and consumer writes to `tail`.
- **Rigtorp cursor caching + batching:** `Producer` caches `cached_tail` and `Consumer` caches `cached_head`, touching the cross-thread atomic only when local cached occupancy reads full/empty. Paired with `drain_batch(64)` (amortizing atomic tail publication over 64 × `256 B` slots), `nc-ring` benchmarked at **`656.43 µs`** (`99.84 Melem/s`) for `65,536` `PacketSlot`s vs **`2.565 ms`** (`25.56 Melem/s`) for single-element `pop()` on `rtrb 0.4.1` in `Criterion 0.8`.

### Q2 (`D07`): Why split `(Producer<T>, Consumer<T>)` as `Send + !Sync + !Clone` instead of an `&self` `Arc<Ring<T>>`? How do `loom` and `Miri` complement each other?
- **Compile-time SPSC proof:** If `push(&self)`/`pop(&self)` lived on a `Clone`/`Sync` handle, safe Rust callers could invoke two producers concurrently and cause data races in the `UnsafeCell<MaybeUninit<T>>` buffer. Requiring `&mut self` on non-`Clone`, `!Sync` `(Producer, Consumer)` halves makes SPSC uniqueness enforced by the borrow checker.
- **`loom` vs `Miri`:** `loom` exhaustively explores thread interleavings and atomic release-acquire visibility (`loom 0.7` ran `3/3` exhaustive tests plus a broken-`Relaxed` negative test that failed with `Causality violation` as expected), whereas `Miri` tracks aliasing, provenance (`-Zmiri-strict-provenance` / Stacked Borrows + Tree Borrows), uninitialized memory reads, and leaks across `unsafe` pointer casts. Both are needed because `loom` doesn't validate raw-pointer aliasing rules and normal `Miri` doesn't exhaustively enumerate weak-memory reorderings.

### Q3 (`D09`): How does `nc-parse` eliminate Wireshark/tcpdump-style OOB and DoS CVEs? What about TCP `optlen=0`, DNS loops, and `payload_len` on snaplen truncation?
- **`#![forbid(unsafe_code)]` + lint denial:** `nc-parse` forbids `unsafe`, `clippy::indexing_slicing`, `unwrap_used`, and `panic`. `PacketCursor` strictly advances using checked slice splits (`split_at_checked`, `split_first_chunk`, `from_be_bytes`), returning typed `TruncatedAt` or `ParseError` counters (`proptest` + `329.2M` initial / `349M+` cumulative fuzz runs with `0` crashes).
- **Classic traps handled:** TCP option `len == 0` or `len < 2` exits with `Malformed(TcpBadOptionLength)` so option loops always terminate in `<= 40` bytes; DNS QNAME parsing maintains a `[u64; 8]` visited-offset bitmap + `MAX_JUMPS = 16` + strict backward-only pointer invariant (`target >= 12 && target < cur_pos && target < dns.len()`, stopping D03 self-loops and D09 mid-label traps).
- **`payload_len` from wire lengths:** With `240 B` snaplen (`cap_len`), a 1,500B TCP segment has `cap_len = 240`, so naive `cap_len - hdrs` corrupts `SEG.LEN` and `retx_bytes`. `nc-parse` computes `payload_len` strictly from `ip_total_len - ip_hdr - l4_hdr` (with `BIG TCP` fallback only when `ip_total_len == 0 && wire_len > 1514`), stripping Ethernet trailing padding by clamping remaining L4 slice length to `ip_total_len`.

### Q4 (`D10` / `D12`): Why write a custom PAX columnar store (`.nchr`) instead of SQLite or Parquet? Why positional `read_at` instead of `mmap`?
- **SQLite / Parquet tradeoffs:** Row-oriented SQLite suffers B-tree write amplification and bloats on per-packet metadata (`~50 B/pkt` uncompressed vs `4.74–17.88 B/pkt` here); generic Arrow/Parquet pulls dozens of heavy dependencies, doesn't guarantee zero-copy slice safety under corrupt files without heavy runtime overhead, and lacks single-vantage network-specific footer envelopes (`max_ts_prefix`/`min_ts_suffix`) and 3-stage partial-column CRC32C checks (`preamble`, `directory`, per-column chunk).
- **No `mmap`:** Memory-mapped files leak `SIGBUS` crashes on truncated disks/USB, block async Tokio reactors on unnoticed major page faults, fail `Miri`, and lock segment files against retention unlinks on Windows. Using positional reads (`pread`/`seek_read`) into a `128 MiB` `LruBlockCache` isolates I/O cleanly inside blocking pools and enables late materialization (`ts_us` + filter predicates first -> `[u64; 1024]` bitmask -> remaining columns only for matched rows).

### Q5 (`D14`): Why do naive `mean + k*sigma` EWMA detectors fail on network traffic, and how does `nc-engine::detect` fix them?
- **Breakdown point & baseline poisoning:** Network rates are heavy-tailed and bursty; a single `10 ms` microburst blows up variance (`sigma`), masking subsequent floods (`mean + 3*sigma` threshold jumps sky-high). Worse, continuous EWMA absorbs an ongoing 30-second SYN flood into its baseline until the detector turns off mid-attack.
- **NetChronos design:** Uses a 60-second circular stack `RollingRobustStats` (`median + 1.4826 * MAD`, 50% breakdown point) paired with minimum activity/sigma floors (preventing zero-inflation false positives during quiet nights), **freezes baseline updates during `Pending`/`Active`/`Cooldown`**, pairs `SynFlood` with normalized non-parametric **CUSUM** (`S+`) and 5-state Schmitt hysteresis (`4 s` cooldown merge), degrades cleanly when `SYN-ACK`s are unseen (`unidirectional_degraded`), and handles `0..5 s` floods via `WarmupFloor`.

### Q6 (`D17`): How do you guard against self-deception in benchmarks?
- **Stated conditions & failure modes:** All benchmarks explicitly report CPU (`i5-13420H` WSL2 `Ubuntu-22.04` `ext4`), build profile (`--release`/`--bench` `lto="thin"`), cache state (`LRU-cold` vs `LRU-warm`, noting WSL2 `Guest-Cold / Host-Warm` double-cache limitation), and limiting factors (`syn_flood` floors at `14.02 B/pkt` due to 4k-dict abort; `incident_demo` macrobench is `976k pps` vs `scale_2m`'s `8.67M pps` because uniform constants compress away block encoding work).
- **Steady-state allocation scoping:** The `dhat` 0-allocation assertion (`delta_blocks = 0`) is explicitly scoped **post-warmup steady state** across 10,000 mixed packets after initial flow insertions and excludes disk segment flush allocations.

