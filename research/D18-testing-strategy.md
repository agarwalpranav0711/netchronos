# Domain 18: Verification & Testing Strategy

- **Domain:** 18 — Verification, Fuzzing, Formal Concurrency & CI
- **Priority:** P0 (Foundation — Week 1 Day 1 prerequisite)
- **Date:** 2026-12-14
- **Builder Environment:** Rust `1.97.1` (`stable-x86_64-pc-windows-msvc` host) + WSL2 Ubuntu-22.04 (`D:\wsl`)
- **Primary Reference:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (especially Sections 7–20 and 26)
- **Target Scope:** `nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`, `nc-capture`, `nc-server`, `nc-cli`, `web/`, `testdata/`, `.github/workflows/`

---

## A. Layered Verification Philosophy & Test Pyramid

NetChronos combines three high-risk systems surfaces: `unsafe` lock-free concurrency (`nc-ring`), untrusted binary network parsing (`nc-parse`), and custom on-disk binary encoding with crash recovery (`nc-store`). A single test tier cannot verify all three safely or quickly. Instead, verification is organized into five complementary tiers ordered by execution frequency and cost:

```
                      /\
                     /  \      Tier 4: E2E Replay, Nightly Fuzz Soak, Bench Smoke
                    /----\     (Minutes–Hours | WSL2 / ubuntu-latest nightly)
                   /      \
                  /--------\   Tier 3: Formal Concurrency (loom), UB (Miri), Fault Injection
                 /----------\  (Seconds–Minutes | Pre-merge CI on Linux/WSL2)
                /            \
               /--------------\ Tier 2: Differential Oracles, Proptest, Golden TSV Snapshots
              /----------------\ (Seconds | Every `cargo test` on Windows & Linux)
             /                  \
            /--------------------\ Tier 1: Deterministic Unit & TypeScript Contract Tests
           /----------------------\ (<2s | Every file save)
          /________________________\
                   Tier 0: `cargo fmt`, `clippy -D warnings`, `tsc --noEmit`, Fixture Budget
```

### Crate-to-Verification Matrix

| Crate / Target | Tier 1 (Unit / Contract) | Tier 2 (Proptest / Golden / Diff) | Tier 3 (Loom / Miri / Fault) | Tier 4 (Fuzz / E2E) | Host Support (Win vs WSL2/Linux) |
|---|---|---|---|---|---|
| `nc-ring` | Full/empty, wraparound, `Drop` leak counter | Proptest random push/pop sequences | **Loom** (`--cfg loom`), **Miri** (Stacked + Tree Borrows) | 100M-item stress test (`#[ignore]`, `--release`) | Unit/Loom/Stress: Both; Miri: WSL2/Linux (nightly) |
| `nc-parse` | Per-layer byte arrays, `ParseError` variants | Checked-in `tshark` `.golden.tsv`, **proptest** no-panic | Miri over `&[u8]` slice parser | **`cargo-fuzz`** (`fuzz_parse_packet`) | Unit/Proptest/Golden: Both; Fuzz/Miri: WSL2/Linux |
| `nc-flow` | Handshake, RTT, Karn's rule, RST, retx | Proptest 5-tuple symmetry, `u32` seq wrap, eviction cap | Miri on table + eviction paths | Replayed multi-flow incident pcaps | Both |
| `nc-store` | Varint/zigzag, RLE, dict, CRC32 round-trip | Proptest blocks, **Differential oracle** vs linear scan, aggregate rollup | **Bit-flip**, **truncation recovery**, Miri via `BlockSource` | **`cargo-fuzz`** (`fuzz_store_decode`) | Unit/Diff/Fault: Both (`mmap` excluded under Miri); Fuzz: WSL2/Linux |
| `nc-detect` | EWMA math, min-duration, hysteresis | Proptest finite float invariants (no `NaN`/`Inf`) | — | Deterministic scripted incident replay | Both |
| `nc-capture` | Classic `.pcap` header/packet parser, snaplen | Checked-in fixture counts vs `capinfos` metadata | — | Live `pcap` test `#[ignore]` (`CAP_NET_RAW`/Npcap) | Replay: Both; Live: feature-gated (`live-capture`) |
| `nc-server` | Filter struct parser, HTTP route handlers | Proptest filter grammar + wire binary round-trip | — | **`cargo-fuzz`** (`fuzz_query_filter`) | HTTP/WS: Both; Fuzz: WSL2/Linux |
| `nc-cli` | CLI arg parsing, temp-dir config | — | — | Full E2E `replay` -> `store` -> `query` | Both |
| `web/` | `decode.ts` typed-array tests (`node --test`) | Golden binary frame fixtures emitted by `nc-server` | — | `tsc --noEmit` strict check | Both (Node 24+) |

---

## B. Unit, Stress & Frontend Contract Tests

### 1. Rust Crate Unit & Integration Standards

- **Zero-Panic Guarantee on Untrusted Data:** All functions in `nc-parse`, `nc-capture` (file reader), `nc-store` (decoder), and `nc-server` (query parser) return typed `Result<_, E>` values. Unit tests explicitly exercise minimum lengths (`0`, `1`, `13`, `14`, `33`, `53` bytes), boundary header fields (`ihl = 4` vs `5` vs `15` vs `16`, `data_offset = 4` vs `5`), and arithmetic underflow traps (`ip.total_len < ihl * 4`, `udp.length < 8`).
- **SPSC Drop & Memory Leak Counting (`nc-ring`):** Because `about.md` Section 9's initial `Ring<T>` sketch omits `Drop`, write a deterministic `DropTracker(Arc<AtomicUsize>)` test that pushes 5 elements into a capacity-8 ring, pops 2, drops the ring, and asserts all 5 items were dropped exactly once (3 remaining in the buffer + 2 popped).
- **100M Sequence Stress Test (`nc-ring`):**
  - Tag the full 100M-item producer/consumer test with `#[ignore = "stress test: run with --release -- --ignored"]` so default `cargo test` in debug mode finishes in <5s instead of blocking every developer edit.
  - Scale the iteration count via `cfg!(miri)` so Miri can run the exact same ordering invariant logic without timing out:

```rust
const STRESS_COUNT: u64 = if cfg!(miri) {
    256
} else if cfg!(debug_assertions) {
    100_000
} else {
    100_000_000
};
```

- **Local Index Cache Correctness (`nc-ring`):** If implementing the Section 9 optional local `cached_head` / `cached_tail` optimization, test wraparound specifically where `head` crosses capacity multiples (`cap - 1 -> cap -> cap + 1`) and `usize::MAX - 2 -> 0 -> 1` (via a `#[cfg(test)]` constructor seeding `head = tail = usize::MAX - 2`) to verify `head.wrapping_sub(tail)` never misfires on stale cached indices.

### 2. Frontend TypeScript & Binary Framing Contract (`web/`)

`about.md` Section 15 proposes wrapping compact little-endian binary responses in `Float32Array` or `Uint32Array` inside `web/src/decode.ts`.

> [!WARNING]
> **Precision Trap in `about.md` Section 15:** A 32-bit float (`Float32Array`) only has **24 bits of significand precision** (~16.7 million). Microsecond Unix timestamps (`ts_us` ~ $1.79 \times 10^{15}$) and large byte counters exceed `2^24`, causing catastrophic silent timestamp aliasing if decoded into `Float32Array`. Bucket timestamps must be transmitted as relative `u32` offsets from `start_ts_us` (`u64`) or decoded using `DataView.getBigUint64(..., true)` / `Float64Array` (safe integer precision up to $2^{53} - 1 \approx 9 \times 10^{15}$).

Use **Node.js 24's native TypeScript type-stripping** (`node --test`) paired with `tsc --noEmit` (`erasableSyntaxOnly: true`, `verbatimModuleSyntax: true`) to keep frontend tests fast and zero-bundler-config:
- `web/src/decode.test.ts` parses binary bucket and packet buffers matching the exact Rust little-endian layout (including non-4-byte-aligned header edge cases, empty responses `count == 0`, and timestamps near $2^{52}$).
- `web/src/api.test.ts` validates zoom-level resolution selection (`1 ms` -> `10 ms` -> `100 ms` -> `1 s` -> `10 s` targeting 1–2 buckets per CSS pixel) and request cancellation (`AbortController`) during rapid scrubbing.

---

## C. Golden Tests Against `tshark -T fields`

Calling `tshark` dynamically inside `cargo test` fails on Windows runners without Wireshark, breaks offline builds, and introduces subtle drift across Wireshark 3.x/4.x dissector changes. Instead, **check in deterministic `.golden.tsv` files** alongside `testdata/*.pcap`, execute offline byte-for-snapshot comparisons in `cargo test`, and isolate live `tshark` execution to an explicit regeneration script and a Linux drift-check CI job.

### 1. Deterministic `tshark` Invocation

To force `tshark` to match wire-level `PacketMeta` semantics (especially raw TCP sequence numbers and offline name handling), freeze preferences explicitly:

```bash
tshark -n \
  -o tcp.relative_sequence_numbers:false \
  -r testdata/01_tcp_handshake_data.pcap \
  -T fields \
  -E header=y \
  -E separator=/t \
  -E quote=n \
  -E occurrence=f \
  -e frame.number \
  -e frame.time_epoch \
  -e frame.len \
  -e frame.cap_len \
  -e eth.type \
  -e vlan.id \
  -e ip.src \
  -e ip.dst \
  -e ip.proto \
  -e ip.hdr_len \
  -e ip.len \
  -e ip.frag_offset \
  -e tcp.srcport \
  -e tcp.dstport \
  -e tcp.seq \
  -e tcp.ack \
  -e tcp.flags \
  -e tcp.hdr_len \
  -e tcp.len \
  -e udp.srcport \
  -e udp.dstport \
  -e udp.length \
  -e dns.id \
  -e dns.flags.response \
  -e dns.flags.rcode \
  -e dns.qry.name
```

**Why each flag is mandatory:**
- `-n`: Disables network name resolution (eliminates DNS lookups and non-deterministic hostnames).
- `-o tcp.relative_sequence_numbers:false`: Disables Wireshark's default zero-based relative `seq`/`ack` rewriting so `tcp.seq` and `tcp.ack` match wire `u32` values in `PacketMeta`.
- `-T fields -E header=y -E separator=/t -E quote=n -E occurrence=f`: Produces a deterministic, unquoted TSV using `tshark`'s `/t` tab specifier and picks only the first occurrence if a malformed/tunneled packet has stacked headers.

### 2. Canonicalization Rules for Edge Cases

When comparing `nc-parse::parse_packet` output to the `.golden.tsv` file in Rust (`crates/nc-parse/tests/golden_tshark.rs`):
1. **Timestamps:** Convert `frame.time_epoch` (decimal string `SEC.NANOSEC`) by truncating/rounding consistently to integer `u64` microseconds (`ts_us`), matching the capture layer's microsecond resolution.
2. **TCP Flags:** `tshark` renders `tcp.flags` as hex (`0x0012` or `0x02`); parse base-16 and mask to `u8` (`FIN..CWR` bits `0x00..=0xFF`), excluding the Experimental Nonce/Accurate ECN bits above bit 7 if `PacketMeta.tcp_flags` is `u8`.
3. **Truncated Captures (`caplen < wire_len`):** When `snaplen` truncates inside TCP options or DNS labels, `tshark` may suppress `tcp.len` or `dns.qry.name` (`""`), whereas NetChronos returns either partial header metadata (`PacketMeta`) or `ParseError::TooShort`. The golden comparator explicitly asserts the documented v1 behavior for truncated fixtures rather than silently ignoring empty `tshark` columns.
4. **Non-First IPv4 Fragments (`ip.frag_offset > 0`):** `tshark` does not dissect L4 ports on trailing fragments (`tcp.srcport == ""`), matching `about.md` Section 10's rule ("mark others as fragments and do not parse transport"). Assert `src_port == 0 && dst_port == 0 && is_fragment == true`.

---

## D. Property-Based (`proptest`) & Differential Testing

### 1. Property-Based Testing (`proptest` `v1.12.0`)

Add `proptest = "1.12"` under `[workspace.dependencies]` / `[dev-dependencies]`. Scale case counts cleanly so CI and Miri remain fast:

```rust
fn proptest_config() -> proptest::test_runner::Config {
    let cases = if cfg!(miri) { 8 } else { 256 };
    proptest::test_runner::Config::with_cases(cases)
}
```

**Core Property Suites:**
1. **`nc-parse` (Total No-Panic & Length Monotonicity):**
   - `prop_parse_arbitrary_bytes_never_panics`: For any `Vec<u8>` of length `0..=256`, `parse_packet(&bytes, 0)` returns `Ok(_)` or `Err(_)`, never panicking or overflowing.
   - `prop_parse_mutated_valid_frame_never_panics`: Start from a valid Ethernet+IPv4+TCP/UDP/DNS frame generator, randomly truncate to `0..frame.len()` or flip `1..=8` bytes (`ihl`, `total_len`, `data_offset`, DNS `0xC0` pointer offsets); assert zero panics and zero integer underflows.
   - `prop_structured_packet_roundtrip`: Generate valid `PacketSpec` (`src_ip`, `dst_ip`, `ports`, `flags`, `seq`, `ack`, `vlan: Option<u16>`, `payload_len`), serialize into wire bytes, parse, and assert exact field equality.
2. **`nc-flow` (Canonical Key & Wraparound):**
   - `prop_flow_key_direction_symmetry`: `FlowKey::canonical(a, b, pa, pb, proto)` equals `FlowKey::canonical(b, a, pb, pa, proto)` with inverted `Direction` bit (`Dir::Forward` <-> `Dir::Reverse`) unless endpoints are identical (`a == b && pa == pb`).
   - `prop_seq_wraparound_monotonic`: Advancing `seq` across `u32::MAX` by `1..=1460` bytes must NOT trigger `is_retransmit == true`.
   - `prop_table_never_exceeds_cap`: Feeding $N \in [1, 5000]$ random unique 5-tuples into a flow table configured with `max_flows = 128` keeps `table.len() <= 128` and `evictions >= N.saturating_sub(128)`.
3. **`nc-store` (Lossless Column Encoding):**
   - `prop_block_roundtrip`: For `n in 1..=2000` (and boundary `n = 65_536` in a dedicated unit test), arbitrary monotonic/non-decreasing `ts_us` (including `0`, microsecond jumps of $10^{12}$, and identical timestamps), arbitrary IPs (both high-cardinality random and low-cardinality `4`-IP repeats to stress dictionary vs raw fallback), arbitrary `proto`/`tcp_flags`/`wire_len`/`seq`/`ack`/`payload_len`/`derived_flags`: `decode_block(encode_block(&rows)) == rows`.
   - `prop_zigzag_varint_roundtrip`: Exhaustively tests `0`, `1`, `-1`, `i64::MIN`, `i64::MAX`, and random `i64` values through `zigzag_encode`/`varint_encode` and decode.

### 2. Differential Testing Oracle (`nc-store` Query & Pre-Aggregates)

Differential testing eliminates silent bugs in block skipping, binary search, and rollup math by comparing the fast optimized engine against an intentionally dumb, obviously correct reference oracle (`Vec<PacketMeta>` linear scan):

1. **Query Differential Oracle:**
   - Generate a random multi-segment dataset (e.g., 5–12 segments, 3–8 blocks per segment, variable block sizes `1..=512`, intentional timestamp gaps and identical-timestamp bursts).
   - Generate 200 random `(from_ts, to_ts, FilterSpec)` queries covering: empty intervals (`from > to`), out-of-bounds intervals, exact block boundary hits (`to == block.ts_min`, `from == block.ts_max`), single-packet windows, and combinations of `ip`, `port`, `proto`, `flags` (testing `flag_summary` block-skipping!), and `retransmit=true`.
   - Assert **bit-for-bit equality** between `store.query(from, to, &filter)` and `raw_rows.iter().filter(|r| matches_naive(r, from, to, &filter))`.
2. **Pre-Aggregate Consistency Invariant:**
   - For every generated dataset and every query window `[t0, t1]` aligned to bucket boundaries:
     - Sum of `1 ms` buckets == sum of `10 ms` buckets == `100 ms` == `1 s` == `10 s` buckets (for `packets`, `bytes`, `syn`, `syn_ack`, `rst`, `fin`, `retransmits`, `dns_errors`, `drops`).
     - Bucket totals == direct linear scan totals over raw packets in `[t0, t1)`.

---

## E. Coverage-Guided Fuzzing (`cargo-fuzz` + OSS-Fuzz / ClusterFuzzLite / CI)

> [!IMPORTANT]
> **Windows Host Constraint:** `cargo-fuzz` (`v0.13.2`, built on LLVM `libFuzzer` + AddressSanitizer) **does not support `x86_64-pc-windows-msvc`**. All local fuzzing must execute inside the builder's **WSL2 Ubuntu-22.04 (`D:\wsl`)** environment, and CI fuzzing must run strictly on `ubuntu-latest`.

### 1. Three High-Value Fuzz Targets (`fuzz/fuzz_targets/`)

| Target | Entry Point Tested | Input Strategy | Critical Bugs Caught |
|---|---|---|---|
| `fuzz_parse_packet` | `nc_parse::parse_packet(data, 0)` | Raw `&[u8]` (plus `arbitrary` structured packet option) | Slice OOB, `ihl`/`doff` underflow, infinite DNS compression pointer loops |
| `fuzz_store_decode` | `nc_store::SegmentReader::from_bytes(data)` + full block decode | Raw `&[u8]` pretending to be `.nchr` segment/block | Corrupt `packet_count = u32::MAX` OOM (`Vec::with_capacity` panic), bad `column_offsets`, varint overread, CRC bypass |
| `fuzz_query_filter` | `nc_server::parse_filter(s)` | UTF-8 `&str` via `arbitrary::Arbitrary` | Panic on malformed IP/port/flag tokens, unbounded allocations on huge filter strings |

**Why `fuzz_store_decode` is mandatory:** `about.md` Section 20 only plans fuzzing for `nc-parse`, yet `nc-store` parses binary headers (`packet_count`, `column_offsets`, LEB128 varints) from disk/mmap. If a truncated or corrupted segment passes unchecked counts to `Vec::with_capacity`, `nc-store` panics or aborts with OOM on recovery. Fuzzing the decoder guarantees bounded-memory rejection (`packet_count <= MAX_BLOCK_PACKETS` and offset monotonicity checks before allocation).

### 2. Corpus, Dictionary & CI Execution

- **Seed Corpus (`fuzz/corpus/<target>/`):** Seed `fuzz_parse_packet` with individual packet byte slices extracted from `testdata/*.pcap` (so libFuzzer immediately explores valid Ethernet/VLAN/IPv4/TCP/UDP/DNS branches on second 1 instead of wasting hours discovering `0x0800`). Seed `fuzz_store_decode` with 2–3 tiny valid encoded `.nchr` blocks.
- **Dictionary (`fuzz/fuzz.dict`):** Include 2-byte EtherTypes (`"\x08\x00"`, `"\x81\x00"`, `"\x86\xdd"`), DNS pointer prefix (`"\xc0\x0c"`), segment magic (`"NCHR"`), and filter tokens (`"ip="`, `"flags="`).
- **Local WSL2 Soak & CI Bounded Runs:**
  - Local WSL2 deep soak (Week 1 Day 4+): `cargo +nightly fuzz run fuzz_parse_packet fuzz/corpus/fuzz_parse_packet -- -dict=fuzz/fuzz.dict -max_total_time=1800` (30 min+ per target; track total runtime honestly for README).
  - GitHub Actions PR/Nightly smoke check (`ubuntu-latest`): `cargo fuzz run <target> -- -max_total_time=120` (bounded via `-max_total_time` so CI terminates cleanly). For automated PR-diff + batch fuzzing inside GitHub Actions, adopt **ClusterFuzzLite** (`google/clusterfuzzlite/.github/workflows/build_and_run_ci.yml@main` with `language: rust`, `sanitizer: address`); post-`v0.1.0` launch, if NetChronos meets adoption thresholds, onboard to **OSS-Fuzz** (`projects/netchronos/` with `project.yaml`, `Dockerfile` using `gcr.io/oss-fuzz-base/base-builder-rust`, and `build.sh` running `cargo fuzz build --release` across `address` and `undefined` sanitizers).
- **Crash Promotion Workflow:** Every crash artifact in `fuzz/artifacts/` is minimized with `cargo fuzz tmin <target> <artifact>` and committed as a tiny (<1 KB) permanent regression test in `crates/<crate>/tests/fuzz_regressions.rs` (or `testdata/08_malformed_fuzz_reg.pcap`).

---

## F. Concurrency Model Checking (`loom`) & UB Verification (`Miri`)

### 1. `loom` Model Checking (`nc-ring`, `loom = "0.7.3"`)

Standard stress tests miss rare weak-memory-model reorderings (e.g., relaxed load/store bugs that happen to pass on x86-64 TSO but fail on ARM64 or under compiler reordering). `loom` explores thread interleavings under the C11 memory model.

**Required Isolation Pattern in `crates/nc-ring/Cargo.toml` & `src/sync.rs`:**

```toml
[target.'cfg(loom)'.dependencies]
loom = "0.7"
```

```rust
#[cfg(not(loom))]
pub(crate) mod sync {
    pub(crate) use std::cell::UnsafeCell;
    pub(crate) use std::sync::atomic::{AtomicUsize, Ordering};
    pub(crate) use std::sync::Arc;
    #[inline(always)]
    pub(crate) fn yield_now() { std::hint::spin_loop(); }
}

#[cfg(loom)]
pub(crate) mod sync {
    pub(crate) use loom::cell::UnsafeCell;
    pub(crate) use loom::sync::atomic::{AtomicUsize, Ordering};
    pub(crate) use loom::sync::Arc;
    #[inline(always)]
    pub(crate) fn yield_now() { loom::thread::yield_now(); }
}
```

**Three Critical `loom` Guardrails (Fixing `about.md` Traps):**
1. **Use `loom::sync::Arc`, NEVER `std::sync::Arc`:** `std::sync::Arc` hides atomic refcount synchronization from Loom's tracker; when producer and consumer threads drop `Arc<Ring<T>>`, `loom` will emit false positives or miss drop races.
2. **Always call `loom::thread::yield_now()` in retry loops:** Loom's scheduler is non-preemptive on tight spins; spinning on `try_push`/`try_pop` without `yield_now()` hangs or starves the other thread.
3. **Control State-Space Explosion:** Run with `RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release`, use capacity `CAP = 2` or `CAP = 4`, push `3` to `5` items (enough to force full-buffer backpressure and index wraparound), and bound preemptions in CI with `LOOM_MAX_PREEMPTIONS=2` (and `LOOM_CHECKPOINT_FILE` if debugging deep traces).

**Mandatory `loom` Test Cases (`crates/nc-ring/tests/loom_ring.rs`):**
- `loom_spsc_wraparound_fifo`: Capacity 2, producer pushes `0..4`, consumer pops `0..4`, asserts exact FIFO sequence.
- `loom_spsc_drop_unread_items`: Capacity 4, producer pushes `0..3`, consumer pops `0..1`, threads drop `Arc`, `DropTracker` asserts all 3 allocated items were dropped with zero double-free or leak.
- `loom_spsc_zero_copy_claim_publish` (once claim/publish exists): Producer mutates slot via `&mut MaybeUninit<Slot>` then publishes; consumer reads slot before advancing `tail`.

### 2. `Miri` Undefined Behavior Detection (Nightly Toolchain)

Miri interprets Rust MIR to catch out-of-bounds pointer arithmetic, uninitialized `MaybeUninit` reads, data races, memory leaks, and pointer-aliasing UB.

**Dual Aliasing Model Matrix (Stacked Borrows + Tree Borrows):**
Run Miri under **both** the default Stacked Borrows model and the newer Tree Borrows model, plus strict provenance and alignment checks:

```bash
# Run 1: Default Stacked Borrows + Strict Provenance + Symbolic Alignment + Aggressive Preemption
MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-preemption-rate=0.05" \
  cargo +nightly miri test -p nc-ring -p nc-parse -p nc-flow

# Run 2: Tree Borrows (catches valid interior-mutability idioms vs real aliasing UB)
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-preemption-rate=0.05" \
  cargo +nightly miri test -p nc-ring -p nc-parse -p nc-flow
```

**Handling `memmap2` Under Miri (`nc-store`):**
Miri does **not** support file-backed `mmap`/`munmap` syscalls and immediately aborts with an `unsupported operation` error. Do NOT let this block Miri verification of `nc-store`'s unsafe/slice/varint decoding logic:
- Introduce a tiny `BlockBytes` / `BlockSource` enum or trait (`#[cfg(not(miri))] Mmap(memmap2::Mmap)` and `InMemory(Vec<u8>)` / `&[u8]`).
- Gate file-backed `memmap2` tests with `#[cfg(not(miri))]` so `cargo +nightly miri test -p nc-store` executes all block encoding/decoding, varint, CRC, and corruption tests over `InMemory` buffers cleanly.

---

## G. Crash-Recovery, Bit-Flip Corruption & Truncation Testing

On-disk `.nchr` segments are NetChronos's durability guarantee. Tests in `crates/nc-store/tests/fault_injection.rs` validate that corrupted or partially written files fail safely and recover cleanly without OOM or panics.

### 1. Bit-Flip & Adversarial Header Corruption Matrix

Given a valid multi-block `.nchr` segment, systematically inject single-bit flips, byte-zeroing, and adversarial sentinel values (`0x0000_0000`, `0xFFFF_FFFF`) at every structural region:

| Corrupted Region | Fault Injected | Expected Behavior |
|---|---|---|
| **File Header** | Flip bit in `"NCHR"` magic or set `version = 99` | `Err(StoreError::BadMagic \| UnsupportedVersion)` immediately on open |
| **Block Header `magic`** | Flip 1 bit in block 1 magic | Block 0 readable; recovery stops cleanly before block 1 (`Recovered { valid_blocks: 1 }`) |
| **Block Header `packet_count`** | Set `packet_count = u32::MAX` (`4_294_967_295`) or `0` | Rejected against `MAX_BLOCK_PACKETS` (65,536) and byte length **before** `Vec::with_capacity`; zero OOM |
| **Block Header `ts_min` / `ts_max`** | Invert `ts_min > ts_max` | Rejected by header invariant validator (or prevented from false query skipping) |
| **Block Header `column_offsets`** | Non-monotonic offsets or offset past block end | Rejected with `StoreError::CorruptOffsets` before slicing |
| **Encoded Column Body** | Flip 1 bit at byte `0`, `mid`, `end-1` of timestamp/IP/flags body | **CRC32 verification fails** (`Err(StoreError::CrcMismatch)`), never returns garbage data |
| **Footer / Trailer** | Corrupt footer CRC or trailer `footer_offset` (`> file_len`) | Falls back to sequential block-scan recovery; rebuilds valid footer for intact blocks |

### 2. Truncation Crash-Recovery Matrix

Simulate `kill -9` / power loss at 7 deterministic byte offsets of a 3-block sealed segment (total size $S$):
1. `0 bytes` (empty file created before header write) -> `0` blocks recovered, no panic.
2. `Halfway through File Header` -> `Err(TruncatedHeader)`, treated as empty/corrupt segment cleanly.
3. `Mid Block 0` (partial first block) -> `0` blocks recovered cleanly.
4. `Exact end of Block 1` (unsealed file: 2 complete CRC-verified blocks, no footer/trailer) -> Recovery scan salvages **both Block 0 and Block 1**, rebuilds sparse index `(ts_min, ts_max, offset)` and missing pre-aggregates if needed, and query returns exact Block 0 + Block 1 rows.
5. `Mid Block 2` (2 complete blocks + torn tail block) -> Recovery salvages Blocks 0 and 1, truncates/ignores torn Block 2, verifies CRC of salvaged blocks.
6. `Mid Footer` -> Recovery ignores torn footer, falls back to block scan, salvages all 3 blocks.
7. `Mid Trailer` (complete footer, torn 16-byte trailer) -> Recovery salvages all 3 blocks cleanly.

### 3. Retention & Segment Rotation Safety

Test segment rotation (`max_bytes` / `max_duration`) and retention cap eviction: write 5 small segments with `retention_cap = 3 segments`, verify the oldest 2 segments are deleted, `/api/range` updates `earliest_ts` accurately, and an active query racing with retention deletion never panics (returns clean `NotFound` or holds open file descriptor until query completes on Linux, and handles Windows open-file delete semantics explicitly).

---

## H. End-to-End Replay, Incident Detectors & API/UI Parity

### 1. Deterministic Incident Detection Suite (`nc-detect`)

Because incident detectors (`about.md` Section 14) rely on EWMA baselines, minimum window durations, and hysteresis, live-only tests are too flaky for CI. Test `nc-detect` against deterministic synthetic time-series and self-generated `.pcap` fixtures:
- **Positive Detection Tests:**
  - `detect_syn_flood`: 20s calm baseline (`100 pps`, balanced SYN/SYN-ACK/ACK) followed by 5s SYN burst (`2000 SYN/s`, completion ratio `< 0.05`) from `198.51.100.77`. Assert `IncidentKind::SynFlood` triggers within `[t_start, t_start + 2s]`, ends cleanly after cooldown, and ranks `198.51.100.77` as #1 top offender.
  - `detect_rst_storm`, `detect_retransmit_spike`, `detect_latency_spike` (`p99 RTT > m * rolling median`, verifying Karn's rule excludes retransmitted segments from poisoning RTT!).
- **Negative / Anti-Flapping Tests:**
  - `no_flap_single_window_spike`: A 1-window spike (< `min_duration` = 2 consecutive windows) must emit **0 incidents**.
  - `hysteresis_prevents_oscillation`: Metric hovering right below `start_threshold` after triggering stays active until dropping below `end_threshold`, emitting 1 contiguous incident rather than 5 micro-incidents.

### 2. End-to-End Pipeline & Cross-Language Wire Parity

1. **`nc-cli` E2E Replay (`crates/nc-cli/tests/e2e_replay.rs`):**
   - Run `netchronos replay --input testdata/06_syn_flood_mini.pcap --out <tempdir>` (and `07_retransmit_rst.pcap`).
   - Verify exit code `0`, drop counter `== 0`, parse errors `== 0`, segment files written and sealed, and `nc-server` query router (`/api/status`, `/api/range`, `/api/buckets`, `/api/packets`, `/api/incidents`, `/api/flows`) returns exact expected counts matching the golden `.tsv`.
2. **Rust -> TypeScript Binary Wire Contract Test:**
   - A Rust test helper serializes canonical `/api/buckets` and `/api/packets` binary payloads (or verifies byte layout against a checked-in binary snapshot in `web/testdata/`), and `web/src/decode.test.ts` decodes those exact bytes under Node 24 (`node --test`), guaranteeing `nc-server` and `web/src/decode.ts` never drift on struct alignment, endianness, or `u64` timestamp scaling.

---

## I. Tiny, Legally Safe, Self-Generated `.pcap` Fixtures (`testdata/`, <500 KB)

### Privacy & Size Policy

1. **Zero Personal/Real Captures in Git:** Never commit `tcpdump` captures of home/university/Wi-Fi traffic (raw IPs, MACs, and DNS hostnames leak personal metadata). All checked-in `.pcap` files use **RFC 5737 TEST-NET** IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), locally administered MACs (`02:00:00:00:00:xx`), and `.example` / `.invalid` (RFC 2606) DNS domains.
2. **Hard Size Budget:** Total size of `testdata/` must stay **<= 150 KB** target, with a hard CI gate at **< 500 KB**. (Never commit 20,000-packet captures to git; keep multi-MB benchmark pcaps gitignored in `benches/data/` and generated on demand by a seeded script).

### Checked-In Fixture Manifest (~65 KB Total)

| File | Packets | Est. Size | What It Exercises | Companion Golden |
|---|---:|---:|---|---|
| `01_tcp_handshake_data.pcap` | 20 | ~2.2 KB | Clean Eth II + IPv4 (IHL=5) + TCP 3-way handshake, payload, FIN teardown | `01_tcp_handshake_data.golden.tsv` |
| `02_vlan_8021q_options.pcap` | 12 | ~1.5 KB | 802.1Q VLAN (`0x8100`), IPv4 options (`IHL=6..15`), TCP options (`doff=8..10`) | `02_vlan_8021q_options.golden.tsv` |
| `03_ipv4_fragmented.pcap` | 8 | ~1.0 KB | IPv4 first fragment (`MF=1, offset=0`) + trailing fragments (`offset > 0`) | `03_ipv4_fragmented.golden.tsv` |
| `04_snaplen_truncated.pcap` | 10 | ~1.2 KB | `caplen < wire_len` (64B, 54B, 34B, 14B snaplen cuts mid-TCP/IP/Eth) | `04_snaplen_truncated.golden.tsv` |
| `05_dns_compression_loop.pcap` | 12 | ~1.4 KB | Valid UDP DNS query/NXDOMAIN response, 2-hop pointer compression, **malicious pointer loop** (`0xC0 0x0C` self-loop) | `05_dns_compression_loop.golden.tsv` |
| `06_syn_flood_mini.pcap` | 400 | ~30.0 KB | 10s calm baseline (10 pps) + 3s SYN flood (100 SYN/s from `198.51.100.77`, 0 ACKs) for E2E & detector tests | `06_syn_flood_mini.golden.tsv` |
| `07_retransmit_rst.pcap` | 120 | ~10.0 KB | Out-of-order vs true TCP retransmits, Karn's rule RTT sample, burst of RSTs (`RST storm`) | `07_retransmit_rst.golden.tsv` |
| `08_malformed_fuzz_reg.pcap` | 16 | ~1.5 KB | Non-IPv4 EtherType (`ARP 0x0806`, `IPv6 0x86DD`), `ihl=3`, `total_len=10`, `udp.len=4`, fuzz crash regressions | — (error-count fixture) |
| **Total** | **598** | **~48.8 KB** | **<10% of the 500 KB hard ceiling** | **All `.tsv` ~25 KB** |

### Deterministic Generator (`scripts/make_test_pcaps.py`)

Write a zero-root, pure-Python (`struct.pack`) or Scapy deterministic generator (`scripts/make_test_pcaps.py`) that emits classic libpcap (`0xa1b2c3d4`, version `2.4`, `LINKTYPE_ETHERNET = 1`) with hardcoded epoch timestamps (`1760000000.000000` + deterministic offsets). Because it uses pure file I/O (not live sockets), it executes identically on Windows 11 and WSL2 Ubuntu-22.04 with no `sudo`, no `tc netem`, and byte-identical output every run. Keep live `scapy` / `tc netem` scripts (`scripts/gen_syn_flood.py`, `scripts/netem_loss.sh`) strictly for Week 4 live demo recording.

---

## J. GitHub Actions CI Workflow Design (2026 Current Standards)

### Verified 2026 Action & Platform Rules

1. **Node 24 Runner Compatibility:** GitHub Actions dropped Node 20 for JS actions; pin modern major action versions (`actions/checkout@v7`, `actions/setup-node@v7`, `Swatinem/rust-cache@v2`).
2. **Ordering Toolchain Before Cache:** Always place `dtolnay/rust-toolchain` directly **before** `Swatinem/rust-cache@v2` so the cache key hashes the active `rustc` version.
3. **Windows `pcap` / `wpcap.dll` Runtime Trap:** Even if Npcap SDK `1.17` (`npcap-sdk-1.17.zip`) provides `wpcap.lib` at compile time via `LIB`, hard-linking `wpcap.dll` crashes `cargo test` on `windows-latest` with `STATUS_DLL_NOT_FOUND` (`0xc0000135`) because Npcap's driver DLL is not pre-installed. **Fix:** Put `pcap` crate behind a `live-capture` Cargo feature in `nc-capture` (`default = []` enables pure-Rust `.pcap` replay) **and** add MSVC `/DELAYLOAD:wpcap.dll` + `delayimp.lib` in `nc-capture/build.rs` when `live-capture` is enabled on Windows.
4. **Non-Interactive `tshark` on Ubuntu:** Installing `tshark` on `ubuntu-latest` hangs on `wireshark-common`'s setuid debconf prompt unless `DEBIAN_FRONTEND=noninteractive` and `debconf-set-selections` are passed.

### Complete CI Workflow (`.github/workflows/ci.yml`)

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

env:
  CARGO_TERM_COLOR: always

jobs:
  lint-and-test:
    name: Build & Test (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - uses: actions/checkout@v7

      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: stable
          components: clippy, rustfmt

      - uses: Swatinem/rust-cache@v2

      - name: Check testdata size budget (< 500 KB)
        if: runner.os == 'Linux'
        run: |
          total_kb=$(du -sk testdata | cut -f1)
          echo "testdata size: ${total_kb} KB"
          test "$total_kb" -lt 500

      - name: Check formatting & lints
        if: runner.os == 'Linux'
        run: |
          cargo fmt --all -- --check
          cargo clippy --workspace --all-targets -- -D warnings

      - name: Run workspace tests (pure-Rust replay default)
        run: cargo test --workspace

      - name: Install libpcap-dev (Linux live-capture build check)
        if: runner.os == 'Linux'
        run: |
          sudo apt-get update
          sudo apt-get install -y libpcap-dev

      - name: Download Npcap SDK 1.17 (Windows live-capture build check)
        if: runner.os == 'Windows'
        shell: pwsh
        run: |
          Invoke-WebRequest -Uri "https://npcap.com/dist/npcap-sdk-1.17.zip" -OutFile "$env:TEMP\npcap-sdk.zip"
          Expand-Archive -Path "$env:TEMP\npcap-sdk.zip" -DestinationPath "$env:TEMP\npcap-sdk" -Force
          echo "LIB=$env:TEMP\npcap-sdk\Lib\x64;$env:LIB" >> $env:GITHUB_ENV

      - name: Compile-check live-capture feature & delayload tests
        run: cargo test --workspace --features nc-capture/live-capture --no-run

  loom-check:
    name: Loom Model Check (nc-ring)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: stable
      - uses: Swatinem/rust-cache@v2
      - name: Run loom interleavings
        env:
          RUSTFLAGS: "--cfg loom"
          LOOM_MAX_PREEMPTIONS: "2"
        run: cargo test -p nc-ring --release --test loom_ring

  miri-ub:
    name: Miri UB Check (Stacked + Tree Borrows)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: nightly
          components: miri
      - uses: Swatinem/rust-cache@v2
        with:
          key: miri-nightly
      - name: Miri Stacked Borrows (nc-ring, nc-parse, nc-store memory)
        env:
          MIRIFLAGS: "-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-preemption-rate=0.05"
        run: cargo +nightly miri test -p nc-ring -p nc-parse -p nc-store
      - name: Miri Tree Borrows (nc-ring, nc-parse)
        env:
          MIRIFLAGS: "-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-preemption-rate=0.05"
        run: cargo +nightly miri test -p nc-ring -p nc-parse

  fuzz-smoke:
    name: Cargo-Fuzz Smoke Check (Linux)
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        target: [fuzz_parse_packet, fuzz_store_decode, fuzz_query_filter]
    steps:
      - uses: actions/checkout@v7
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: nightly
      - uses: Swatinem/rust-cache@v2
        with:
          workspaces: fuzz
      - name: Install cargo-fuzz
        run: cargo install cargo-fuzz --locked
      - name: Bounded libFuzzer smoke run (90s)
        run: cargo +nightly fuzz run ${{ matrix.target }} fuzz/corpus/${{ matrix.target }} -- -max_total_time=90

  tshark-golden-drift:
    name: TShark Golden Drift Check
    runs-on: ubuntu-latest
    continue-on-error: true # Advisory: shields PRs from upstream Wireshark output format shifts
    steps:
      - uses: actions/checkout@v7
      - name: Install tshark non-interactively
        run: |
          echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections
          sudo DEBIAN_FRONTEND=noninteractive apt-get update
          sudo DEBIAN_FRONTEND=noninteractive apt-get install -y tshark wireshark-common
      - name: Verify checked-in .golden.tsv snapshots match live tshark
        run: bash scripts/verify_golden_tshark.sh

  web-check:
    name: Web TypeScript & Contract Tests
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: web
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: "24"
          # Add cache: "npm" + cache-dependency-path: "web/package-lock.json" once lockfile is committed
      - run: npm ci
      - run: npx tsc --noEmit
      - run: node --test src/**/*.test.ts
```

*(Note: Once `fuzz-smoke` matures, move longer 10–30 min fuzzing + `LOOM_MAX_PREEMPTIONS=3` + 100M ring stress test into a scheduled `.github/workflows/nightly-verify.yml` cron job so PR feedback stays under ~5 minutes.)*

### Windows vs Linux Matrix Considerations

| Aspect | `windows-latest` (`x86_64-pc-windows-msvc`) | `ubuntu-latest` / WSL2 Ubuntu-22.04 |
|---|---|---|
| Pure-Rust unit, `proptest`, golden `.tsv`, `nc-store` recovery, `web/` | Full native support | Full native support |
| `nc-capture` `live-capture` | Needs Npcap SDK `1.17` `LIB` + `/DELAYLOAD:wpcap.dll`; live sniffing blocked without Npcap driver | Needs `libpcap-dev`; live sniffing blocked without `CAP_NET_RAW` (`#[ignore]`) |
| `cargo-fuzz` (`libFuzzer` + ASan) | **Unsupported on MSVC** — omit from Windows job | Full support (`ubuntu-latest` + WSL2) |
| `Miri` | Possible on Windows nightly, but slower & Linux target shim coverage is stronger | Primary Miri gate (`ubuntu-latest` + WSL2) |
| `tshark` golden drift | Not installed by default | Non-interactive `apt-get` (`DEBIAN_FRONTEND=noninteractive`) |
| File locking during segment retention tests | Windows rejects unlinking a file currently mapped by `memmap2`! Test explicit handle drop before delete | Linux unlinks open `mmap` files while reader keeps inode valid |

> [!CAUTION]
> **Windows `mmap` Retention Gotcha:** Notice the bottom row above! On Linux, `fs::remove_file` succeeds while a reader holds a `memmap2::Mmap` open. On Windows, `fs::remove_file` fails with `PermissionDenied` (`ERROR_SHARING_VIOLATION`) if any `Mmap` handle is still open! Writing a cross-platform retention test in `nc-store` catches this exact Windows bug early (solved by ref-counted segment handles + deferred delete queue or positional file reads on Windows).

---

## K. Prioritized First 20 Tests to Write (Weeks 1–2)

Aligned directly with `about.md` Section 19 (Days 1–14):

| # | Week / Day | Crate | Exact Test Name / Module | Technique | Exact Invariant Verified |
|---:|---|---|---|---|---|
| 1 | W1 / D1 | `nc-capture` | `pcap_reader::tests::reads_fixture_packet_count_and_ts` | Unit | Classic `.pcap` reader extracts exact packet count, `ts_us`, `caplen`, and `wire_len` from `01_tcp_handshake_data.pcap` |
| 2 | W1 / D1 | `nc-capture` | `pcap_reader::tests::rejects_truncated_pcap_header_and_record` | Unit | Truncated global header (<24B) or packet record returns `Err`, never panics or over-allocates |
| 3 | W1 / D2 | `nc-parse` | `eth_ip::tests::parses_eth_vlan_and_ipv4_options` | Unit | Ethernet II + 802.1Q (`0x8100`) skip + IPv4 `IHL = 5..=15` returns exact header lengths and addresses |
| 4 | W1 / D2 | `nc-parse` | `eth_ip::tests::marks_non_first_ipv4_fragment` | Unit | IPv4 packet with `frag_offset > 0` sets fragment flag and skips transport parsing (`src_port == 0`) |
| 5 | W1 / D3 | `nc-parse` | `transport::tests::parses_tcp_udp_and_truncation_payload_len` | Unit | TCP flags/seq/ack/doff and UDP length parsed accurately; `caplen < wire_len` clamps safely without underflow |
| 6 | W1 / D3 | `nc-parse` | `golden_tshark::matches_checked_in_golden_tsv` | Golden | `nc-parse` matches `01..04` `.golden.tsv` field-for-field (`ip`, `port`, `proto`, raw `seq`/`ack`, `flags`, `payload_len`) |
| 7 | W1 / D4 | `nc-parse` | `dns::tests::rejects_dns_compression_pointer_loop` | Unit / Reg | Self-referential `0xC0 0x0C` DNS name pointer terminates at hop cap with `Err(ParseError::MalformedDns)`, zero infinite loop |
| 8 | W1 / D4 | `nc-parse` | `proptest_parse::prop_arbitrary_bytes_never_panic` | Proptest | Arbitrary `&[u8]` (`0..=256B`) and truncated valid frames never panic or trigger arithmetic overflow |
| 9 | W1 / D5 | `nc-ring` | `ring::tests::fifo_wraparound_full_empty_and_drop_count` | Unit | Capacity-4 SPSC ring wraps `head`/`tail`, rejects push when full, returns `None` empty, and drops unread items cleanly |
| 10 | W1 / D5 | `nc-ring` | `ring::tests::stress_100m_sequential_order` (`#[ignore]`) | Stress | 100M sequence numbers (`256` under `#[cfg(miri)]`) transfer cross-thread with 0 loss, 0 duplication, exact FIFO order |
| 11 | W1 / D6 | `nc-ring` | `loom_ring::loom_spsc_wraparound_and_early_drop` | Loom | Exhaustive C11 memory-ordering check (`--cfg loom`) over wraparound push/pop and early producer/consumer `Drop` |
| 12 | W1 / D6 | `nc-ring` | `ring::tests::miri_preemption_order_and_leaks` | Miri | `cargo miri test` (Stacked + Tree Borrows) proves zero UB in `UnsafeCell<MaybeUninit<T>>`, zero leaks, valid provenance |
| 13 | W1 / D7 | `nc-cli` | `pipeline::tests::replay_to_ring_to_parser_counts` | Integration | Capture reader -> `nc-ring` -> `nc-parse` counts match `testdata/06_syn_flood_mini.pcap` with 0 ring drops |
| 14 | W2 / D8 | `nc-flow` | `table::tests::flow_key_normalization_and_seq_wraparound` | Proptest + Unit | Bidirectional 5-tuples normalize identically; `seq` wrapping `0xFFFF_FFF0 -> 0x0000_0010` is NOT flagged as retransmit |
| 15 | W2 / D8 | `nc-flow` | `table::tests::handshake_rtt_karns_rule_and_eviction_cap` | Unit | SYN/SYN-ACK computes RTT; retransmitted segment excluded (Karn); table enforces `max_flows` cap and increments eviction counter |
| 16 | W2 / D9–10 | `nc-store` | `codec::tests::prop_block_encode_decode_roundtrip` | Proptest | Delta-of-delta + zigzag + varint timestamps, dict/RLE columns, and derived flag bitmaps decode bit-for-bit identically |
| 17 | W2 / D11 | `nc-store` | `fault_injection::bitflip_body_and_corrupt_packet_count` | Fault | Single-bit flip in body triggers `CrcMismatch`; `packet_count = u32::MAX` rejected before allocation (zero OOM) |
| 18 | W2 / D11 | `nc-store` | `fault_injection::truncation_recovery_salvages_intact_blocks` | Crash-Rec | Segment truncated mid-block-2 and missing trailer recovers blocks 0..=1 via CRC scan and rebuilds sparse index |
| 19 | W2 / D12 | `nc-store` | `differential_query::prop_indexed_matches_brute_force` | Differential | Binary-search + `flag_summary` block-skipping query matches brute-force scan across random `[from, to]` & filter combinations |
| 20 | W2 / D13 | `nc-store` | `aggregates::tests::fine_buckets_rollup_equals_coarse_and_raw` | Differential | Sum of `1 ms` buckets equals `10 ms` / `100 ms` / `1 s` / `10 s` rolled-up buckets and equals raw packet scan totals |

---

## 5.1 Verify: Cross-Checking the Testing Strategy

| Verification Dimension | Check Against Constraints & `about.md` | Status |
|---|---|---|
| **Every `about.md` Section 26 Risk** | Unsafe `nc-ring` -> Loom + Miri (Stacked & Tree) + `DropTracker`; Untrusted parser -> Proptest + Fuzz + Golden; Retransmit heuristic -> `u32` wraparound + documented limits; Capture permissions -> feature-gated `live-capture` + offline replay; Scope creep -> first 20 tests mapped 1:1 to Days 1–14. | Covered |
| **Builder Machine Compatibility** | Windows MSVC (`1.97.1`) runs Tiers 1–2 (`fmt`, `clippy`, `test`, `proptest`, golden `.tsv`, `differential`, fault injection, `tsc`, `node --test`); WSL2 Ubuntu-22.04 (`D:\wsl`) runs `cargo-fuzz`, `Miri`, and `tshark` golden regeneration. Zero installs required on `C:\` by CI/docs. | Covered |
| **Fixture Privacy & Git Hygiene** | Only synthetic RFC 5737 / RFC 2606 `.pcap` fixtures (`~48.8 KB`, CI guard `< 500 KB`), zero personal traffic committed. | Covered |
| **Tooling Versions & Flags (2026)** | Verified `dtolnay/rust-toolchain`, `Swatinem/rust-cache@v2`, `actions/checkout@v7`, `actions/setup-node@v7`, Node 24 `node --test`, `proptest 1.12`, `cargo-fuzz 0.13.2`, `arbitrary 1.5`, `loom 0.7.3`, Npcap SDK `1.17`, `tshark -n -o tcp.relative_sequence_numbers:false -E separator=/t -E quote=n -E occurrence=f`, Miri `-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-symbolic-alignment-check`. | Verified via web search |

---

## 5.2 Red-Team Critique & `about.md` Section 20 Challenges

Challenging `about.md` Section 20 (and coupled sections 9, 10, 15, 18, 19) exposes seven concrete gaps that would fail or stall a builder on Windows + WSL2:

1. **`cargo-fuzz` Cannot Run Natively on Windows MSVC:**
   - *`about.md` claim:* Day 4 runs `cargo-fuzz`, Section 20 lists `cargo-fuzz` generically alongside unit tests.
   - *Challenge:* The builder's primary Rust toolchain is `stable-x86_64-pc-windows-msvc`. `libFuzzer` + ASan lack Windows MSVC support in `cargo-fuzz`. Fuzzing **must** be explicitly routed to WSL2 locally and `ubuntu-latest` in CI, with `-max_total_time` bounds in CI so jobs exit cleanly.
2. **Miri Needs Nightly, `#[cfg(miri)]` Scaling, and `memmap2` Bypass:**
   - *`about.md` claim:* Section 9 pairs "100M sequence numbers" with Miri; Section 12 uses `memmap2`; Section 20 adds "Miri on ring crate" without scaling or `mmap` caveats.
   - *Challenge:* Interpreting 100M items under Miri takes hours (1,000x–10,000x slowdown), and Miri aborts on `memmap2` file-backed `mmap` syscalls (`unsupported operation`). Solution: `#[cfg(miri)]` scaling constants (`256` items), `BlockSource` in-memory abstraction for `nc-store`, `#[cfg(not(miri))]` on file-mmap tests, plus testing both Stacked Borrows and `-Zmiri-tree-borrows`.
3. **Live `tshark` Inside `cargo test` Breaks Portability & Determinism:**
   - *`about.md` claim:* Section 20 runs "Golden vs `tshark`" and "compare counts and a sample of packets to `tshark`" in tests.
   - *Challenge:* `tshark` is absent on standard Windows CI, hangs Ubuntu `apt-get` without `DEBIAN_FRONTEND=noninteractive`, defaults to relative TCP sequence numbers (`tcp.relative_sequence_numbers:true`), and subtly shifts output formatting across Wireshark upgrades. Solution: check in `.golden.tsv` snapshots generated with `-n -o tcp.relative_sequence_numbers:false`, run `cargo test` purely against `.golden.tsv`, and isolate `tshark` in an advisory Linux drift job.
4. **Unconditional `pcap` Crate Linking Breaks Windows CI (`STATUS_DLL_NOT_FOUND`):**
   - *`about.md` claim:* Section 17/20 includes `nc-capture` (`libpcap`) in default workspace `cargo test`.
   - *Challenge:* Linking `wpcap.lib` (even with Npcap SDK `1.17`) creates a hard PE import on `wpcap.dll`. On `windows-latest` runners lacking the Npcap runtime driver, **every** test binary linking `nc-capture` crashes at launch with `0xc0000135` (`STATUS_DLL_NOT_FOUND`), and live sniffing fails without `CAP_NET_RAW`. Solution: feature-gate `live-capture`, use MSVC `/DELAYLOAD:wpcap.dll` in `build.rs`, and mark live-NIC tests `#[ignore]`.
5. **Missing `nc-store` & `nc-server` Fuzz Targets (OOM Risk):**
   - *`about.md` claim:* Section 20 only specifies fuzzing for `nc-parse`.
   - *Challenge:* `nc-store` decodes untrusted binary headers (`packet_count`, `column_offsets`, LEB128 varints) during crash recovery. Corrupted counts can panic with `capacity overflow` or OOM before CRC checks run. Add `fuzz_store_decode` and `fuzz_query_filter` alongside `fuzz_parse_packet`.
6. **Loom Example Bugs in `about.md` Section 9 (`std::sync::Arc`, Missing `yield_now()`):**
   - *`about.md` claim:* Section 9's sketch imports `std::sync::Arc` and uses tight retry loops.
   - *Challenge:* Under `--cfg loom`, `std::sync::Arc` hides drop synchronization from Loom and spin loops without `loom::thread::yield_now()` deadlock Loom's cooperative scheduler. Fix via conditional `nc-ring::sync` module (`loom::sync::Arc` + `yield_now()`) and `LOOM_MAX_PREEMPTIONS=2`.
7. **`Float32Array` Timestamp Precision Loss & Missing Wire Contract Tests:**
   - *`about.md` claim:* Section 15 suggests `Float32Array` / `Uint32Array` for browser binary buffers, and Section 20 omits frontend tests completely.
   - *Challenge:* `Float32Array` (24-bit mantissa) corrupts microsecond `u64` timestamps ($>2^{50}$). Require relative `u32` offsets or `Float64Array`/`BigUint64Array` + cross-language Rust->TypeScript tests under `tsc --noEmit` and Node 24 `node --test`.

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-D18-01: Checked-In `.golden.tsv` Snapshots + Isolated Advisory `tshark` Drift Job
- **Context:** Direct `tshark` invocation inside `cargo test` fails when `tshark` is missing (Windows CI), relies on non-deterministic defaults (relative TCP seqs, DNS lookups), and breaks on Wireshark version differences.
- **Decision:** Generate deterministic `.golden.tsv` snapshots offline using `tshark -n -o tcp.relative_sequence_numbers:false -T fields -E header=y -E separator=/t -E quote=n -E occurrence=f`, commit them in `testdata/`, assert against them in `cargo test`, and run live `tshark` verification only in a `continue-on-error: true` Ubuntu CI drift job.
- **Alternatives Considered:** Spawning `tshark` inside every `cargo test` run (rejected: brittle, slow, fails on Windows); writing expected tuples purely by hand (rejected: risks encoding our own parser misunderstandings).
- **Consequences:** Golden tests run in milliseconds on both Windows and Linux with zero external binaries; parser output stays anchored to Wireshark's dissector.

### ADR-D18-02: Feature-Gated `live-capture` (`nc-capture`) + Windows `/DELAYLOAD:wpcap.dll`
- **Context:** Linking `pcap` unconditionally fails Windows CI test startup with `STATUS_DLL_NOT_FOUND` (`0xc0000135`) when `wpcap.dll` is absent, and live NIC capture needs `CAP_NET_RAW`/Npcap privileges unavailable on CI runners.
- **Decision:** Keep pure-Rust `.pcap` replay as `nc-capture`'s default path; gate `pcap` crate bindings behind `--features live-capture`; add `/DELAYLOAD:wpcap.dll` + `delayimp.lib` in `nc-capture/build.rs` on Windows MSVC; mark live-NIC tests `#[ignore]`.
- **Alternatives Considered:** Mocking `libpcap` globally or installing Npcap OEM driver in Windows CI (rejected: silent driver install requires admin/licensing complications).
- **Consequences:** `cargo test --workspace` compiles and passes cleanly on every OS; Windows CI still verifies `live-capture` compilation against Npcap SDK `1.17`.

### ADR-D18-03: Linux/WSL2 Execution for `cargo-fuzz` & `Miri`, with `#[cfg(miri)]` Scaling and `BlockSource` Abstraction
- **Context:** `cargo-fuzz` does not support Windows MSVC, Miri requires nightly and chokes on 100M loops, and Miri rejects `memmap2` file-backed `mmap` syscalls.
- **Decision:** Run `cargo-fuzz` and `Miri` (both Stacked Borrows and `-Zmiri-tree-borrows`) locally in WSL2 (`D:\wsl`) and on `ubuntu-latest` CI; scale heavy stress loops via `cfg!(miri)`; abstract `nc-store`'s reader buffer behind `BlockSource` (`InMemory` vs `#[cfg(not(miri))] Mmap`).
- **Alternatives Considered:** Skipping Miri on `nc-store` entirely or switching primary dev to pure Linux (rejected: builder develops natively on Windows 11 + WSL2, and `nc-store` unsafe/slice decoders still benefit from Miri).
- **Consequences:** Full UB and fuzz coverage without fighting Windows toolchain gaps or sacrificing native Windows day-to-day velocity.

### ADR-D18-04: Differential Oracle (`Indexed + Block-Skip` vs `Brute-Force`) & Multi-Res Rollup Invariant for `nc-store`
- **Context:** Sparse block indices, `flag_summary` bitmaps, delta-of-delta decoders, and multi-resolution pre-aggregates are prone to subtle off-by-one boundary bugs that simple round-trip unit tests miss.
- **Decision:** Implement a naive brute-force linear-scan reference query in test code and run randomized differential tests across segment/block boundaries and filter combinations, plus an invariant asserting sum(`1ms`) == `10ms..10s` == raw totals.
- **Alternatives Considered:** Only testing a handful of hardcoded sample queries (rejected: fails to catch block-boundary or `flag_summary` skip bugs).
- **Consequences:** High mathematical confidence in both fast-path query pruning and timeline zoom-level consistency.

### ADR-D18-05: Synthetic RFC 5737 `.pcap` Fixture Generator (`testdata/` < 500 KB)
- **Context:** Committing real captures leaks private IPs/hostnames and bloats git history (`20k` packets is several MB).
- **Decision:** Check in 8 tiny deterministic synthetic `.pcap` fixtures (`~48.8 KB` total, CI hard cap `< 500 KB`) generated by `scripts/make_test_pcaps.py` using RFC 5737 TEST-NET IPs and RFC 2606 domains, covering all protocol edge cases and incident scenarios. Keep multi-million-packet benchmark datasets gitignored and generated locally.
- **Alternatives Considered:** Downloading Wireshark/Netresec captures during CI (rejected: external URL flakiness, potential bloat, unclear test expectations).
- **Consequences:** Zero legal/privacy risk, instant clones, and deterministic CI across Windows and Linux.

### ADR-D18-06: Cross-Language Binary Wire Contract Test (`nc-server` -> Node 24 `node --test`)
- **Context:** `nc-server` emits custom little-endian binary frames consumed by TypeScript typed arrays (`web/src/decode.ts`), where endianness, alignment, or `Float32Array` timestamp truncation breaks the UI silently.
- **Decision:** Enforce TypeScript checking (`tsc --noEmit`) plus unit/contract tests executed natively via Node 24 `node --test` against binary payloads generated from `nc-server`'s exact wire schema, prohibiting `Float32Array` for `u64` timestamps.
- **Alternatives Considered:** Manual browser clicking only (rejected: regressions in binary framing go undetected until manual QA).
- **Consequences:** Fast, zero-browser-overhead verification of binary protocol parity in every PR.
