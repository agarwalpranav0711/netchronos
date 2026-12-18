# NetChronos: Master Project Handbook

> **One-liner:** NetChronos is a flight recorder for network traffic. It records packets continuously, stores them compactly, and lets you rewind to any moment and see exactly what broke.

This file contains everything: who the builder is, the rules the project must satisfy, the final decision and why, the full architecture, byte-level formats, algorithms, a day-by-day plan, testing and benchmark methodology, the demo, the README and resume text, interview preparation, risks, and a master checklist. Treat it as the single source of truth. When you feel tempted to change the plan, come back here.

---

## Table of Contents

1. [About the builder](#1-about-the-builder)
2. [Goals and audience](#2-goals-and-audience)
3. [Non-negotiable filters](#3-non-negotiable-filters)
4. [Idea history and the final decision](#4-idea-history-and-the-final-decision)
5. [Honest positioning vs existing tools](#5-honest-positioning-vs-existing-tools)
6. [Product definition and scope](#6-product-definition-and-scope)
7. [System architecture](#7-system-architecture)
8. [Component 1: Capture layer](#8-component-1-capture-layer)
9. [Component 2: Lock-free SPSC ring buffer](#9-component-2-lock-free-spsc-ring-buffer)
10. [Component 3: Zero-copy packet parser](#10-component-3-zero-copy-packet-parser)
11. [Component 4: Flow table and TCP analysis](#11-component-4-flow-table-and-tcp-analysis)
12. [Component 5: Columnar storage engine](#12-component-5-columnar-storage-engine)
13. [Component 6: Time index and pre-aggregation](#13-component-6-time-index-and-pre-aggregation)
14. [Component 7: Incident detection](#14-component-7-incident-detection)
15. [Component 8: Query server and wire protocol](#15-component-8-query-server-and-wire-protocol)
16. [Component 9: Browser UI](#16-component-9-browser-ui)
17. [Repository structure](#17-repository-structure)
18. [Day-1 setup](#18-day-1-setup)
19. [Day-by-day execution plan](#19-day-by-day-execution-plan)
20. [Testing strategy](#20-testing-strategy)
21. [Benchmark methodology](#21-benchmark-methodology)
22. [The demo](#22-the-demo)
23. [README skeleton](#23-readme-skeleton)
24. [Resume bullets](#24-resume-bullets)
25. [Interview preparation](#25-interview-preparation)
26. [Risks and mitigations](#26-risks-and-mitigations)
27. [Stretch goals](#27-stretch-goals)
28. [Launch plan](#28-launch-plan)
29. [Rules to actually finish](#29-rules-to-actually-finish)
30. [Master checklist](#30-master-checklist)
31. [Glossary](#31-glossary)

---

## 1. About the builder

| Item | Detail |
|---|---|
| GitHub | `agarwalpranav0711` |
| Stage | 2nd-year B.Tech CS at BML Munjal University (BMU), plus the IIT Madras BS in Data Science |
| Progress | Just finished 3rd semester |
| Time window | About 1 month of semester break to build and ship one flagship project |
| Strengths | Fast shipping, Python/TypeScript/JavaScript, WebGPU compute shaders (`mosaic`), byte and signal analysis (`quantum-qtrace`), developer tooling (`agentlens`, `finetune-doctor`) |
| Gap | About 70 repos, many clever 1 to 2 week prototypes, but no deep systems-grade flagship with real scale, concurrency, and hard benchmarks |

**What this means for the plan:** you already ship quickly, so the risk is not "can I build things". The risk is *depth and finishing*. NetChronos is chosen to fill exactly that gap: concurrency, binary formats, storage, and measured performance, wrapped in a visual demo (which plays to your WebGPU and frontend strengths).

**Honest note on Rust:** the plan assumes you will learn or sharpen Rust while building. If you are new to Rust, budget 6 to 8 weeks instead of 4, and do not skip the early weeks on the parser and ring buffer. Those are the foundation.

---

## 2. Goals and audience

**5-year horizon:** broad software engineering and AI/systems roles at top product companies (Google, Amazon, funded startups), while keeping finance and trading firms (JPMC, BlackRock, Goldman Sachs, Morgan Stanley) open. Do not lock into only one sector.

**Who must be impressed:**

1. **Senior engineers and VPs** at Google, Amazon, JPMC, BlackRock. They must respect the low-level CS fundamentals.
2. **Recruiters and the public** on X, GitHub, and Hacker News. They must understand it in 5 seconds and want to share it.

**What the project must prove about you:** you can design a concurrent data pipeline, handle untrusted binary input safely, design a storage format, measure performance honestly, and communicate it clearly.

---

## 3. Non-negotiable filters

| # | Filter | How NetChronos satisfies it |
|---|---|---|
| 1 | Zero AI slop, no wrappers | Pure systems work: capture, parsing, storage, indexing |
| 2 | Not a cliche project | Not a MERN clone, e-commerce app, or chatbot |
| 3 | Explainable in 1 sentence | "A DVR for your network: rewind time and see what broke." |
| 4 | Real data, not a toy | Real packets from a real interface and real pcap files |
| 5 | Stand apart in your batch | A lock-free capture and storage engine with benchmarks is rare at B.Tech level |

**Engineering rules:**

- Build the hard parts yourself: ring buffer, parser, storage format, index.
- Pair the backend with a live visual (timeline UI plus 30-second GIF).
- Publish only measured numbers.
- Scope tightly so it actually ships.

**Honest scoring against the filters:**

| Filter | Score | Comment |
|---|---|---|
| Zero AI slop | 10/10 | Nothing here involves an LLM |
| Real data | 9/10 | Real capture and analysis. Demo "attacks" are generated, which is fine if you say so |
| 1-sentence explainable | 9/10 | Strong |
| Never seen before | 5/10 | Wireshark, Arkime, Zeek, tcpdump exist. Differentiate by angle, not novelty claims |
| Stands apart in batch | 9/10 | Very few will ship this |
| Visual proof | 8/10 | Scrubbable timeline with incident markers |

---

## 4. Idea history and the final decision

1. **Financial contagion simulator (SystemicSim).** Technically interesting but a stylized toy model: no real data, and finance reviewers would dismiss it. It also had overstated claims (invented benchmark numbers, determinism claims that did not hold with `exp()`, unrealistic 60 FPS layout for 50k nodes).
2. **AI agent debugger.** Too close to the AI wrapper space, which violates filter 1.
3. **NetChronos.** Real bytes, real concurrency, real storage design, and a clear visual. Chosen.

**Decision: build NetChronos. Do not start a fourth idea.** Having three ideas in a short time is itself the biggest risk to shipping. A finished, benchmarked, honest NetChronos beats any perfect unfinished idea.

**Only reasons to reconsider:** you strongly dislike low-level networking, or you cannot run Linux at all (a VM or WSL2 works, but live capture is harder; pcap replay still works everywhere).

---

## 5. Honest positioning vs existing tools

| Tool | What it does | Where NetChronos differs |
|---|---|---|
| Wireshark | Deep packet inspection, manual filtering of captured files | NetChronos is continuous, time-first, and detects incidents automatically |
| tcpdump | Capture and print | No storage engine or timeline |
| Arkime | Large-scale full packet capture and search | Heavy infrastructure (Elasticsearch). NetChronos is a single binary with its own storage |
| Zeek | Network analysis framework and logs | Scripting and log-centric, not an interactive rewind UI |
| Commercial "network DVR" products | Similar idea at enterprise scale | Not open, not a learning artifact |

**Do not claim novelty.** Claim a focused angle:

> **Instant time-scrubbing plus automatic incident detection in a single small binary.** Instead of opening a huge file and writing filters, you drag a timeline and the tool tells you "something broke at 14:03:22.417, and here is why".

This is honest and still compelling.

---

## 6. Product definition and scope

### What it is

- A Rust capture engine using a lock-free ring buffer
- A hand-written, zero-copy parser for Ethernet, IPv4, TCP, UDP, and basic DNS
- A custom compressed columnar storage engine with a sparse time index
- Pre-aggregated time buckets so zoomed-out views are instant
- An incident detector (SYN flood, RST storm, retransmission spike, latency tail spike)
- A browser timeline UI you can scrub, filter, and inspect

### What it is not (v1)

- Not a Wireshark replacement
- Not a payload recorder or TLS decryptor
- Not a 10 or 100 Gbps wire-speed recorder
- Not an eBPF project
- Not a security product

### Success definition

The project is **finished** when:

1. It captures live traffic and replays pcap files.
2. It stores headers compactly and queries any time window quickly.
3. The browser timeline scrubs smoothly with filters.
4. Incident markers appear for generated attack/loss scenarios.
5. A README with a GIF, architecture, honest benchmark tables, and limitations is published.

---

## 7. System architecture

```
                      ┌──────────────────────────────────────────────┐
 NIC / pcap file ───► │ Capture thread (libpcap or file reader)      │
                      │  - copies snaplen bytes + timestamp into slot │
                      └──────────────┬───────────────────────────────┘
                                     │  SPSC ring buffer (lock-free, fixed slots)
                                     │  full => drop + increment counter
                      ┌──────────────▼───────────────────────────────┐
                      │ Writer thread                                  │
                      │  1. zero-copy parse  (&[u8] -> PacketMeta)     │
                      │  2. flow table update (TCP state, RTT, retx)   │
                      │  3. incident detector (sliding windows)        │
                      │  4. block builder (column buffers)             │
                      │  5. block flush: encode + compress + write     │
                      └──────────────┬───────────────────────────────┘
                                     │
              ┌──────────────────────▼──────────────────────┐
              │ On-disk segments: blocks + footer index       │
              │ Pre-aggregated buckets (1 ms / 10 ms / 1 s)   │
              │ Incident log                                  │
              └──────────────────────┬──────────────────────┘
                                     │
                      ┌──────────────▼──────────────┐
                      │ Query server (Rust)          │
                      │  HTTP for control, WebSocket │
                      │  binary frames for data      │
                      └──────────────┬──────────────┘
                                     │
                      ┌──────────────▼──────────────┐
                      │ Browser UI (TypeScript)      │
                      │  Canvas2D timeline, filters, │
                      │  flow inspector              │
                      └─────────────────────────────┘
```

### Design principles

1. **The capture thread never blocks.** If the consumer falls behind, drop and count. Show the drop counter in the UI.
2. **No allocation on the hot path.** Slots are preallocated, parsing borrows from the slot.
3. **Headers only.** Payload storage is a stretch goal. It keeps storage small and the privacy story simpler.
4. **Query reads aggregates first.** Raw packets are only read when the user zooms in enough.
5. **Everything measurable.** Counters for packets seen, parsed, dropped, written, malformed.

---

## 8. Component 1: Capture layer

### Sources

- **Live:** the `pcap` crate (libpcap bindings) on a chosen interface, with a BPF filter optional.
- **Replay:** a pcap file reader (write a small one yourself for classic pcap, or use the `pcap-file` crate; writing your own is a good learning step and the format is simple).

### Settings

- `snaplen`: 96 to 128 bytes is enough for headers (Ethernet 14 + IPv4 up to 60 + TCP up to 60). Use 128.
- `promisc`: optional.
- `immediate mode` or small read timeout so packets are not delayed in the kernel buffer.
- Larger kernel buffer (`buffer_size`) to reduce kernel drops. Also read libpcap's own drop stats (`stats()`), and show them as "kernel drops" separately from "ring buffer drops".

### Permissions

| OS | Requirement |
|---|---|
| Linux | root, or `sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netchronos` |
| macOS | BPF device access (root, or ChmodBPF) |
| Windows | Npcap installed |

Recommendation: **develop on Linux or WSL2**. Use pcap replay as the primary development and benchmark path, live capture for the demo.

### Timestamps

libpcap supplies microsecond (or nanosecond with the right setting) timestamps from the kernel. They are **software timestamps**, so they have jitter. State this honestly: "microsecond resolution, software timestamps". Hardware NIC timestamps would be needed for true precision.

### Capture thread behavior

```
loop {
    packet = capture.next()
    slot = ring.try_claim()
    if none { dropped_ring += 1; continue }
    slot.ts = packet.ts
    slot.len_wire = packet.len
    slot.len_cap = min(packet.caplen, SLOT_BYTES)
    slot.data[..len_cap].copy_from_slice(packet.data[..len_cap])
    ring.publish(slot)
}
```

---

## 9. Component 2: Lock-free SPSC ring buffer

### Why SPSC

Exactly one capture thread produces and one writer thread consumes. That lets you avoid locks and CAS loops entirely: only two atomics are needed.

### Design

- Capacity is a power of two, so index wrapping is `i & (cap - 1)`.
- `head` (write position) is written only by the producer, `tail` (read position) only by the consumer.
- Each is on its own cache line (`#[repr(align(64))]`) to prevent false sharing.
- Fixed-size slots (for example 192 bytes: metadata plus 128 snaplen bytes) so nothing allocates.
- Memory ordering:
  - Producer: write slot data, then `head.store(new, Release)`.
  - Consumer: `head.load(Acquire)` to see published slots, read data, then `tail.store(new, Release)`.
  - Producer reads `tail` with `Acquire` to know space is free.
- Optional optimization: cache the other side's index locally and only reload when the cached value says full or empty. This cuts cache-line traffic noticeably.

### Sketch

```rust
use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[repr(align(64))]
struct Padded<T>(T);

pub struct Ring<T> {
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    head: Padded<AtomicUsize>, // producer writes
    tail: Padded<AtomicUsize>, // consumer writes
}

unsafe impl<T: Send> Sync for Ring<T> {}

impl<T> Ring<T> {
    pub fn with_capacity_pow2(cap: usize) -> Arc<Self> {
        assert!(cap.is_power_of_two());
        let buf = (0..cap)
            .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Arc::new(Self {
            buf,
            mask: cap - 1,
            head: Padded(AtomicUsize::new(0)),
            tail: Padded(AtomicUsize::new(0)),
        })
    }

    /// Producer only.
    pub fn try_push(&self, v: T) -> Result<(), T> {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head.wrapping_sub(tail) == self.mask + 1 {
            return Err(v); // full
        }
        unsafe { (*self.buf[head & self.mask].get()).write(v); }
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Consumer only.
    pub fn try_pop(&self) -> Option<T> {
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail == head {
            return None; // empty
        }
        let v = unsafe { (*self.buf[tail & self.mask].get()).assume_init_read() };
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Some(v)
    }
}
```

To enforce single-producer and single-consumer at the type level, split into `Producer` and `Consumer` handles that are `Send` but not `Clone`. Also implement `Drop` to drop any items still in the buffer (important if `T` is not `Copy`).

Note: this version moves `T` by value. For a zero-copy fast path you can instead expose `claim()` / `publish()` that hands out a `&mut` slot to write into directly. Start simple, measure, then optimize.

### Verification

- **loom:** model-check the push/pop interleavings under the C11 memory model (use a small capacity so it explores wraparound).
- **Miri:** run tests under Miri to catch undefined behavior in the `unsafe` blocks.
- **Stress test:** push 100M sequence numbers from one thread, verify the other receives them in order with no loss and no duplication.
- **Benchmark:** throughput (items/sec) and, optionally, latency (time from push to pop).

---

## 10. Component 3: Zero-copy packet parser

### Principle

Parsing means interpreting bytes in place. No copies, no allocation. Functions take `&[u8]` and return small `Copy` structs or typed views. **Every length and offset is bounds-checked**, because packets are untrusted input.

### Layers (v1)

| Layer | Fields you need |
|---|---|
| Ethernet II | dst MAC, src MAC, ethertype (handle 802.1Q VLAN tag: ethertype `0x8100`, skip 4 bytes) |
| IPv4 | version, IHL (header length in 32-bit words), total length, protocol, flags and fragment offset, TTL, src and dst address |
| TCP | src and dst port, seq, ack, data offset, flags (FIN SYN RST PSH ACK URG ECE CWR), window |
| UDP | src and dst port, length |
| DNS (basic) | transaction ID, flags (QR, RCODE), question count, first question name (with compression pointer handling, bounded) |

Later: IPv6, ICMP, TLS record and ClientHello metadata.

### Tricky details to handle

- IHL can be 5 to 15 (20 to 60 bytes). Validate `ihl >= 5` and enough bytes remain.
- TCP data offset can be 5 to 15. Validate.
- Fragmented IPv4: only the first fragment (offset 0) contains the TCP/UDP header. Mark others as fragments and do not parse transport.
- Truncated captures (snaplen shorter than the packet): `caplen < wire length` must be handled gracefully.
- Total-length field may disagree with captured length. Trust the minimum, never read out of bounds.
- DNS name compression pointers can loop. Limit the number of jumps.
- Byte order: network order is big-endian. Use `u16::from_be_bytes` and similar.

### Output record

```rust
#[derive(Copy, Clone)]
pub struct PacketMeta {
    pub ts_us: u64,
    pub wire_len: u32,
    pub src_ip: u32,   // IPv4 for v1; widen later for IPv6
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub payload_len: u16, // computed from lengths, useful for retransmission logic
}
```

### Error handling

Return `Result<PacketMeta, ParseError>` where `ParseError` is a small enum (`TooShort`, `BadVersion`, `BadHeaderLen`, `Unsupported`, and so on). Count each error type. Never panic on any input.

### Verification

- **Unit tests** with hand-crafted byte arrays for each layer.
- **Golden tests:** compare your parser's output against `tshark -T fields` on real pcaps.
- **Property tests** (`proptest`): random bytes must never panic.
- **Fuzzing** (`cargo-fuzz`): run for hours, fix every crash.
- **Benchmark:** packets/sec on a single core using a pcap loaded into memory.

---

## 11. Component 4: Flow table and TCP analysis

### Flow key

5-tuple: `(src_ip, dst_ip, src_port, dst_port, proto)`. Normalize direction so both directions map to the same flow entry (for example order the endpoints), and store which direction each packet travels.

### Per-flow state (v1)

```rust
struct Flow {
    first_ts: u64,
    last_ts: u64,
    packets: [u32; 2],       // per direction
    bytes: [u64; 2],
    max_seq_end: [u32; 2],   // highest seq + payload_len seen, per direction
    syn_ts: Option<u64>,     // time of SYN
    state: TcpState,         // simplified
    retransmits: u32,
    rsts: u32,
    rtt_samples: small ring or running stats
}
```

### Algorithms

**Retransmission heuristic (simple version):** for a data-carrying TCP packet (`payload_len > 0`), if its sequence number is less than the highest sequence end already seen in that direction, it is a *probable* retransmission. Use wraparound-safe comparison (compare `seq.wrapping_sub(max) as i32 < 0`).

False positives to document: out-of-order delivery, keepalives, packets captured on a path that reorders, and sequence wraparound edge cases. State this limitation honestly in the README.

**RTT estimate:** time between SYN and the matching SYN-ACK (handshake RTT). Later, match data segments to their ACKs (the ACK number equals seq plus payload length) for per-flow RTT samples. Exclude retransmitted segments (Karn's rule) so samples are not ambiguous.

**Flow table memory:** a hash map keyed by the 5-tuple with a fast hasher (`ahash` or `fxhash`), plus **idle eviction** (a timeout wheel or periodic sweep) so memory stays bounded under a flood of unique flows. Under a SYN flood the number of flows explodes, so cap the table size and count evictions.

### Outputs

- Per-packet flags: `is_retransmit`, `is_syn`, `is_rst`.
- Flow summaries for the inspector: top talkers, RTT stats, retransmit counts.

---

## 12. Component 5: Columnar storage engine

### Why columnar

Queries usually touch a few columns (timestamp plus one or two filters). Storing each field contiguously compresses far better (similar values together) and lets you skip columns you do not need.

### Segment and block layout

A **segment file** is a sequence of **blocks** plus a footer. A block holds up to **65,536 packets** (tune this by benchmark).

```
Segment file:
  [file header]  magic "NCHR", version u16, flags
  [block 0] [block 1] ... [block k]
  [footer]       block index entries, aggregate summaries, CRC
  [trailer]      footer offset u64, magic

Block:
  [block header]
     magic u32, packet_count u32
     ts_min u64, ts_max u64
     flag_summary u8 bitmap  (which TCP flags appear anywhere in the block)
     column_offsets[ncols]   (u32 each)
     crc32 of body
  [column: timestamp]   delta-of-delta + zigzag + varint
  [column: src_ip]      dictionary + indices, or delta
  [column: dst_ip]      same
  [column: src_port]    dictionary or raw u16 with run-length
  [column: dst_port]    same
  [column: proto]       run-length encoded
  [column: tcp_flags]   run-length encoded
  [column: wire_len]    varint
  [column: seq]         delta vs previous in same flow (stretch) or raw u32
  [column: ack]         raw u32 (v1)
  [column: payload_len] varint
  [column: derived flags] bitmap: is_retransmit, is_syn, is_rst
```

All integers little-endian. Version the format so you can evolve it.

### Timestamp encoding: delta-of-delta

Packet arrivals are roughly regular in bursts, so the *second difference* is often small.

```
t0                      stored raw (u64)
d1 = t1 - t0            stored zigzag varint
dod_i = (t_i - t_{i-1}) - (t_{i-1} - t_{i-2})   stored zigzag varint
```

Zigzag maps signed to unsigned so small negatives stay small: `(n << 1) ^ (n >> 63)`. Varint (LEB128) then uses 1 byte for values below 128.

### Optional compression

After column encoding, optionally apply a general compressor (LZ4 or Zstd via a crate). Measure both options. It is acceptable to ship v1 with only your own encodings, since writing them is the point. Report bytes per packet at each stage in the README:

| Stage | Bytes/packet (fill in) |
|---|---|
| Raw struct | ~32 |
| After column encodings | measure |
| After LZ4/Zstd | measure |

### Durability

- Write blocks sequentially (append-only). Flush on block completion.
- The footer is written when a segment is sealed. On crash, a segment without a valid trailer can be recovered by scanning blocks and checking each CRC.
- Rotate segments by size or time (for example every 256 MB or 10 minutes) so old data can be deleted by retention policy.
- Retention: delete oldest segments when disk use exceeds a cap, giving flight-recorder (ring-on-disk) behavior.

### Reading

`mmap` the segment (via `memmap2`) or use positional reads. Decode only the needed columns of only the needed blocks.

---

## 13. Component 6: Time index and pre-aggregation

### Sparse time index

Because blocks are time-ordered, the footer holds `(ts_min, ts_max, file_offset)` per block. To find a window `[t0, t1]`:

1. Binary-search the block list for the first block with `ts_max >= t0`.
2. Scan blocks until `ts_min > t1`.
3. Within each block decode timestamps, binary search (or linear scan) inside to find exact boundaries, then decode other needed columns.

Cross-segment: keep an in-memory list of segments with their time ranges.

### Pre-aggregated buckets

Raw packets cannot be drawn when the user zooms out to an hour (that would be hundreds of millions of points). Store aggregates at several resolutions, for example **1 ms, 10 ms, 100 ms, 1 s, 10 s**:

Per bucket: `packets`, `bytes`, `syn`, `syn_ack`, `rst`, `fin`, `retransmits`, `dns_errors`, `distinct_src (approx, optional HyperLogLog)`, RTT histogram or quantile sketch, `drops`.

The UI picks the resolution so that roughly one to two buckets map to each screen pixel. Zoomed-out queries then touch a few thousand buckets, which is fast regardless of the number of packets.

Build the 1 ms level in the writer thread as packets arrive. Derive coarser levels by merging (counts add; histograms add).

### Why this matters

This is what makes the timeline *feel* instant. It is also an excellent interview story: "I separated the cheap-to-query aggregate path from the expensive raw-packet path."

---

## 14. Component 7: Incident detection

Run detectors in the writer thread over sliding windows (or off the 1 ms aggregates). Each incident has: type, start time, end time, severity, summary, and top offenders.

| Detector | Signal | Rule (starting point, tune on real data) |
|---|---|---|
| **SYN flood** | Many SYNs, few completed handshakes | In a 1 s window: `SYN count > K` and `SYN-ACK/ACK completion ratio < R`; offenders = top source IPs by SYN count |
| **RST storm** | Spike in RST packets | `RST rate > baseline + n * sigma` or a fixed floor |
| **Retransmission spike** | Packet loss or congestion | `retransmits / data packets > threshold` in a window; offenders = flows with most retransmits |
| **Latency spike** | RTT tail growth | `p99 RTT` in window exceeds `m * rolling median` |
| **Traffic burst** | Sudden pps or bps jump | Compare to an exponentially weighted moving average |
| **Port scan (stretch)** | One source hitting many ports | Distinct destination ports per source above a threshold |

### Baselines

Use an **EWMA** of mean and variance per metric to get an adaptive baseline, and require a minimum duration (for example 2 consecutive windows) to cut flapping. Add hysteresis: start threshold higher than end threshold.

### Honesty

These are heuristics. Document false positives and the parameters. Validate them against your generated demo scenarios and a few real captures. Call them "incident markers", not "attack detection".

---

## 15. Component 8: Query server and wire protocol

### Server

Rust with `axum` (HTTP and WebSocket) or `tokio-tungstenite`. Keep the runtime separate from the capture and writer threads so a slow browser cannot stall capture.

### Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | live stats: pps, bps, ring drops, kernel drops, parse errors, flows, disk usage |
| `GET /api/range` | earliest and latest timestamps available |
| `GET /api/buckets?from&to&res` | pre-aggregated buckets for the timeline |
| `GET /api/packets?from&to&filter&limit` | raw packet rows for a zoomed-in window |
| `GET /api/incidents?from&to` | incident markers |
| `GET /api/flows?from&to&top` | top talkers and flows in a window |
| `WS /ws/live` | live stream of new buckets and incidents |

### Filter syntax

Keep it tiny at first: `ip=1.2.3.4 port=443 proto=tcp flags=SYN,RST retransmit=true`. Parse it into a struct, then apply during the block scan (use block-level `flag_summary` and min/max to skip blocks).

### Binary format over the wire

Use compact binary (fixed-width little-endian arrays) so the browser can wrap the buffer in a `Float32Array` or `Uint32Array` without parsing JSON. For example, a buckets response: a small header (count, resolution, start time) followed by columnar arrays.

---

## 16. Component 9: Browser UI

### Start simple: Canvas2D

WebGPU is not universally supported (Chrome strong, Firefox and Safari patchy). The value is in the engine. Build the UI with **Canvas2D** first. Upgrade to WebGPU only after everything else ships.

### Views

1. **Timeline strip:** stacked area or line chart of packets/sec with overlays for retransmits and RSTs. Incident markers shown as colored flags.
2. **Scrubber:** drag to move the cursor, mouse wheel to zoom, drag the range to select a window. Querying uses the resolution matching the zoom level.
3. **Waterfall / heatmap:** x = time, y = something useful (for example destination port bucket or RTT bucket), color = count. Pre-aggregate on the server into a 2D grid.
4. **Window inspector:** click or select a range and show top talkers, top flows, flags breakdown, and the incident explanation.
5. **Packet table:** virtualized list of raw packets for zoomed-in windows, with a hex view of captured header bytes later.
6. **Health bar:** live pps, drops (ring and kernel), parse errors.

### Performance practices

- Request only the buckets visible, at the right resolution. Debounce scrubbing, cancel stale requests.
- Keep data in typed arrays. Draw with a single pass per frame.
- Use `requestAnimationFrame` and avoid layout thrash.
- Cache fetched ranges client-side.

### Design

Dark theme, strong contrast, minimal chrome. The GIF matters: make normal traffic look calm and the incident look dramatic.

### Stretch: WebGPU

Move the waterfall to WebGPU: upload bucket grids as a storage buffer and render a heatmap quad with a fragment shader. This builds on your `mosaic` experience.

---

## 17. Repository structure

```
netchronos/
├── Cargo.toml                    # workspace
├── README.md
├── LICENSE
├── docs/
│   ├── architecture.md
│   ├── storage-format.md
│   ├── benchmarks.md
│   └── limitations.md
├── crates/
│   ├── nc-ring/                  # SPSC ring buffer (+ loom tests)
│   ├── nc-parse/                 # zero-copy parser (+ fuzz targets)
│   ├── nc-flow/                  # flow table, TCP analysis
│   ├── nc-store/                 # block encoder/decoder, segments, index
│   ├── nc-detect/                # incident detectors
│   ├── nc-capture/               # libpcap and pcap-file sources
│   ├── nc-server/                # axum server, protocol
│   └── nc-cli/                   # `netchronos record|replay|serve|bench`
├── web/
│   ├── package.json
│   ├── src/
│   │   ├── main.ts
│   │   ├── timeline.ts
│   │   ├── heatmap.ts
│   │   ├── api.ts
│   │   └── decode.ts
│   └── index.html
├── fuzz/                         # cargo-fuzz targets
├── benches/                      # Criterion benchmarks
├── scripts/
│   ├── gen_syn_flood.py          # scapy-based traffic generator
│   ├── netem_loss.sh             # tc netem packet loss/latency
│   └── make_test_pcaps.sh
└── testdata/
    └── *.pcap                    # small checked-in fixtures
```

Separate crates make each part independently testable and benchmarkable, and the structure itself signals engineering maturity.

---

## 18. Day-1 setup

### Linux or WSL2 (recommended)

```bash
# toolchain
curl https://sh.rustup.rs -sSf | sh
rustup component add clippy rustfmt miri --toolchain nightly   # miri needs nightly
cargo install cargo-fuzz cargo-criterion

# system deps
sudo apt update
sudo apt install -y libpcap-dev tshark tcpdump python3-scapy nodejs npm

# project
mkdir netchronos && cd netchronos
cargo new --lib crates/nc-ring
cargo new --lib crates/nc-parse
```

Create the workspace `Cargo.toml`:

```toml
[workspace]
resolver = "2"
members = ["crates/*"]

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
debug = true      # keep symbols for profiling
```

### Get test data

- Record a short capture of your own traffic: `sudo tcpdump -i any -w testdata/sample.pcap -c 20000`.
- Download public sample captures (Wireshark sample captures page, Netresec) for varied protocols.
- Generate synthetic scenarios later with scapy and `tc netem`.

### Day-1 target

By the end of day 1: workspace builds, a pcap file reader prints packet count and timestamps, and an Ethernet plus IPv4 parser has tests and matches `tshark` output on at least one capture.

---

## 19. Day-by-day execution plan

Four-week version. If you are new to Rust, stretch each week to two.

### Week 1: foundations (parser, ring buffer, replay)

| Day | Work | Done when |
|---|---|---|
| 1 | Setup, pcap file reader, print timestamps and lengths | Counts match `capinfos` |
| 2 | Ethernet, VLAN, IPv4 parsing with bounds checks and tests | Matches `tshark` on sample pcap |
| 3 | TCP, UDP parsing, `PacketMeta`, error counters | All fields match tshark golden output |
| 4 | Basic DNS parse, proptest (no panics), first fuzz target | Fuzz runs 10+ min with no crashes |
| 5 | SPSC ring buffer, unit tests, stress test | 100M items in order |
| 6 | loom model test, Miri run, ring benchmark | loom and Miri pass |
| 7 | Wire pipeline: replay to ring to parser to counters; first parser throughput benchmark | End-to-end replay prints correct stats |

### Week 2: storage engine and benchmarks

| Day | Work | Done when |
|---|---|---|
| 8 | Flow table, TCP flags, SYN-ACK RTT, retransmit heuristic | Flow stats sane on test pcaps |
| 9 | Block builder, column buffers, raw (unencoded) block writer and reader | Round-trip test passes |
| 10 | Delta-of-delta varint timestamps, dictionary/RLE columns | Round-trip passes, size reduced |
| 11 | Segment file, footer index, CRC, crash recovery scan | Truncated file recovers valid blocks |
| 12 | Time-window query, block skipping, filters | Query results match brute force |
| 13 | 1 ms aggregates and coarser merging | Aggregates equal recomputed totals |
| 14 | Criterion benchmarks: encode, decode, query at 1M and 5M packets | Benchmark table recorded with hardware info |

### Week 3: server and UI

| Day | Work | Done when |
|---|---|---|
| 15 | Axum server, `/api/status`, `/api/buckets`, binary encoding | Browser fetches and decodes buckets |
| 16 | Canvas2D timeline with zoom and pan | Smooth at 1 hour of data |
| 17 | Scrubbing, range selection, `/api/flows` top talkers | Window inspector works |
| 18 | Filters in UI and server | Filter by IP, port, flags |
| 19 | Packet table (virtualized) for zoomed windows | Handles 100k rows smoothly |
| 20 | Live mode over WebSocket, health bar with drops | Live capture updates in browser |
| 21 | Buffer day: fix bugs, profile slow queries | Nothing known broken |

### Week 4: incidents, demo, polish, launch

| Day | Work | Done when |
|---|---|---|
| 22 | SYN flood, RST storm, retransmit detectors, EWMA baselines | Detects scripted scenarios |
| 23 | Incident markers in UI, incident explanation panel | Click marker shows top offenders |
| 24 | Scenario scripts (scapy flood, netem loss); rehearse demo | Reproducible incident every run |
| 25 | Final benchmark runs, write `docs/benchmarks.md` | Every number reproducible with a command |
| 26 | README, architecture diagram, limitations | Reviewed by a friend |
| 27 | Record GIF, polish UI, tag `v0.1.0`, CI (fmt, clippy, tests) | Green CI badge |
| 28 | Launch: GitHub, X thread, Hacker News "Show HN", LinkedIn | Posted |

### If you fall behind

Cut in this order: WebSocket live mode, RTT heatmap, port scan detector, latency detector. **Never cut** benchmarks, tests, the incident demo, or the README.

---

## 20. Testing strategy

| Layer | Technique |
|---|---|
| Ring buffer | Unit, stress (100M items), **loom**, **Miri** |
| Parser | Unit, golden vs `tshark`, **proptest**, **cargo-fuzz** |
| Flow table | Unit with hand-built packet sequences (handshake, retransmit, RST), property tests for key normalization |
| Storage | Round-trip property tests (encode then decode equals input), corruption tests (flip bits, CRC must fail), truncation recovery |
| Query | Compare indexed query vs brute-force scan on random data |
| Aggregates | Sum of fine buckets equals coarse bucket |
| Detectors | Replay scripted scenarios, assert incidents with expected type and time window |
| End to end | Replay a known pcap, compare counts and a sample of packets to `tshark` |
| CI | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, Miri on ring crate |

A test suite and fuzzing story are a strong signal to senior engineers.

---

## 21. Benchmark methodology

### Rules

1. Measure with Criterion (`cargo bench`) in release mode.
2. Record hardware: CPU model, cores, RAM, disk type, OS, kernel version, Rust version.
3. Use fixed, shareable datasets (pcap files or a seeded generator).
4. Report median and spread, not best-case.
5. Every number in the README must have a reproduce command.
6. Warm and cold cache runs are reported separately for queries.

### Metrics to measure and publish

| Metric | How |
|---|---|
| Parser throughput (packets/sec, single core) | Criterion over in-memory pcap |
| Ring buffer throughput (items/sec) and push to pop latency | Two-thread bench |
| Sustained live capture rate with 0 ring drops | Traffic generator at increasing pps, watch drop counters; report the knee |
| Ingest-to-disk throughput | Replay pcap through the full pipeline |
| Compression: bytes per packet | After each encoding stage |
| Query latency: 10 ms window | At 1M and 5M packets, warm and cold |
| Query latency: full-range aggregate view | At 5M and 50M packets |
| Memory usage | Peak RSS during ingest and during query |
| Fuzz | Hours run, crashes found and fixed |

### Presentation

A table per metric with columns: scenario, dataset, hardware, result, command. Add a short "what limits it" note (for example "parser is bounded by memory bandwidth at X").

### Never do

- Do not put a number on your resume or README that you have not measured.
- Do not claim "wire speed". Report the rate you sustained and your drop counters.
- Do not claim "exact microsecond". Say "microsecond-resolution software timestamps".

---

## 22. The demo

### Setup

- Machine running NetChronos live on an interface (or a loopback or veth pair).
- Second terminal for the traffic generator.
- Browser with the timeline open.

### Script (30 seconds in the GIF)

1. **0 to 5 s:** Show normal traffic: smooth packets/sec line, drop counter at 0.
2. **5 to 10 s:** Run `scripts/gen_syn_flood.py` (scapy SYN flood to a local test server) or `scripts/netem_loss.sh` (adds 10 percent loss and delay).
3. **10 to 15 s:** The timeline spikes, a red **SYN FLOOD** or **RETRANSMIT SPIKE** marker appears.
4. **15 to 25 s:** Drag the scrubber back to the start of the incident. The view zooms from the 1 s level down to 1 ms buckets.
5. **25 to 30 s:** Click the window: panel shows the top offending source IP, SYN count versus completed handshakes, and the retransmitting flows.

### Rules

- Only attack your own machines and networks in an isolated lab. Never generate attack traffic toward systems you do not own.
- Say in the README that the incidents are generated, to stay honest.

---

## 23. README skeleton

1. **Title and one-liner**
2. **GIF** (30 seconds, at the top)
3. **Why this exists** (3 sentences)
4. **Features** (bullet list)
5. **Quick start** (3 commands: build, replay sample pcap, open browser)
6. **Architecture** (diagram plus short explanation)
7. **Design highlights** (ring buffer, parser, storage format, aggregates)
8. **Benchmarks** (tables, hardware, reproduce commands)
9. **Testing** (loom, Miri, fuzzing, golden tests)
10. **Limitations** (honest list: software timestamps, heuristic retransmit detection, headers only, IPv4 only, not wire speed, synthetic demo incidents)
11. **Comparison** (table vs Wireshark, Arkime, Zeek)
12. **What I'd do next** (IPv6, AF_XDP or hardware timestamps, TLS metadata, WebGPU renderer, distributed capture)
13. **License and contact**

---

## 24. Resume bullets

Fill the blanks only after measuring.

**Title line:**
> **NetChronos: Network Flight Recorder** (Rust, libpcap, TypeScript)

**Bullets:**

- Built a packet flight recorder in Rust with a lock-free SPSC ring buffer (verified with loom and Miri) and a zero-copy Ethernet/IPv4/TCP/UDP/DNS parser (fuzzed for **[H]** hours), sustaining **[X] pps** with **[Y]** drops on **[hardware]**.
- Designed a custom columnar storage format with delta-of-delta timestamp encoding and a sparse time index, reaching **[Z] bytes/packet** and **[T] ms** to query a 10 ms window out of **[N]M** packets.
- Implemented automatic incident detection (SYN flood, RST storm, retransmission spikes) using flow-level TCP state and EWMA baselines, surfaced in a browser timeline that scrubs through hours of traffic at interactive speed.

**One-line version for a tight resume:**
> Rust network flight recorder: lock-free capture, custom compressed packet store, and a scrubbable incident timeline; **[X] pps**, **[Z] B/packet**, **[T] ms** queries.

---

## 25. Interview preparation

You should be able to answer all of these without notes.

### Concurrency

- Why SPSC rather than MPMC? *No CAS loops needed, simpler, faster, and the pipeline naturally has one producer and one consumer.*
- Why Acquire/Release rather than SeqCst? *Only a happens-before relationship between the slot write and the index publish is needed; SeqCst adds a total order that is unnecessary and costs more on some architectures.*
- What is false sharing and how did you avoid it? *Head and tail on separate cache lines via alignment padding.*
- What happens when the buffer is full? *Drop and count; capture must never block or kernel drops increase.*
- How did you verify correctness? *loom for interleavings, Miri for UB, stress test for ordering.*
- Why a power-of-two capacity? *Wrap with a bitmask instead of modulo.*

### Parsing and networking

- Why is parsing untrusted packets dangerous, and how do you handle it? *Bounds-check every read, never panic, fuzz it.*
- How do you handle IP fragments? *Only the first fragment has the transport header; others are marked and not parsed.*
- How do you detect retransmissions and where does it fail? *Sequence below highest seen in direction; fails with reordering, keepalives, wraparound edge cases.*
- How do you compute RTT? *SYN to SYN-ACK, and data to ACK excluding retransmitted segments (Karn).*
- Why are your timestamps not exact? *Kernel software timestamps; hardware timestamping needs NIC support.*

### Storage

- Why columnar? *Better compression and reading only needed columns.*
- Why delta-of-delta for timestamps? *Arrival intervals are fairly regular so second differences are tiny; zigzag varint stores them in about 1 byte.*
- How does the index work, and what is its complexity? *Binary search over block min/max timestamps, O(log B) to find the start, then sequential blocks.*
- Why pre-aggregate? *Zoomed-out views would otherwise scan hundreds of millions of rows; aggregates make cost independent of packet count.*
- How do you handle crashes? *Append-only blocks with CRC, footer written on seal, recovery scan rebuilds the index.*
- What are the tradeoffs of block size? *Bigger blocks compress better and index smaller but increase query granularity and memory use.*

### Scale and design

- What changes at 10 Gbps? *libpcap cannot keep up. Use AF_XDP or DPDK, multi-queue RSS with per-queue rings, hardware timestamps, and sharded writers.*
- How would you make it multi-host? *Agents capture and ship aggregates and incidents to a central store; raw blocks stay local and are fetched on demand.*
- What would you do about encrypted traffic? *Header-only metadata is still useful; TLS handshake fields (SNI, versions) can be parsed without decryption.*
- What are the privacy considerations? *Header-only storage limits exposure, but IPs are still personal data; add retention limits and access control.*

### Process

- What was the hardest bug? (Prepare a real story.)
- What would you cut or redo? (Prepare an honest answer.)
- How do you know your benchmarks are valid? *Fixed datasets, release builds, recorded hardware, reproduce commands.*

---

## 26. Risks and mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Rust learning curve slows week 1 | High if new | Keep ring buffer simple first; use the plan's 6 to 8 week stretch |
| Permissions and OS capture friction | High | Develop on Linux or WSL2; pcap replay as primary path |
| Unsafe code bugs in ring buffer | Medium | loom, Miri, stress tests; keep `unsafe` minimal and documented |
| Retransmission false positives | Certain | Document the heuristic and its limits |
| Incident thresholds not generalizing | Medium | Frame as heuristic markers, tune on scripted and real captures |
| UI scrubbing feels slow | Medium | Pre-aggregation, request debouncing, typed arrays |
| WebGPU rabbit hole | High | Canvas2D first; WebGPU only as stretch |
| Scope creep and new-idea syndrome | **Highest** | The Stretch list is the only place new ideas go |
| Demo traffic is considered fake | Low | State clearly that incidents are generated while capture and analysis are real |
| Legal or ethical issue with capture | Low | Capture only your own traffic and lab networks |
| Burnout before polish | Medium | Reserve week 4 entirely for demo and docs |

---

## 27. Stretch goals

Only after the **Must have** list is shipped and tagged.

1. WebGPU heatmap and waterfall renderer
2. IPv6 and ICMP support
3. TLS ClientHello metadata (SNI, version, cipher count) and JA3-style fingerprints
4. Payload capture with a hex view and configurable retention
5. HyperLogLog distinct-source counting in buckets
6. Zstd/LZ4 compression ablation study
7. eBPF or AF_PACKET (TPACKET_V3) capture path with a comparison against libpcap
8. Multi-queue sharded capture
9. Export of a time window back to pcap (so Wireshark can open it)
10. Anomaly detection beyond thresholds (seasonal baselines)
11. Authentication and TLS on the query server

---

## 28. Launch plan

1. **Pre-launch:** README reviewed by 2 friends, CI green, `v0.1.0` tag, release binaries (Linux), a sample pcap so anyone can try it without capturing.
2. **GitHub:** clear title, topics (`rust`, `networking`, `packet-capture`, `observability`, `lock-free`), pinned repo.
3. **X thread:** GIF first, then 4 to 6 tweets: the problem, the architecture, the ring buffer, the storage format, the benchmark table, the link.
4. **Hacker News:** "Show HN: NetChronos, a flight recorder for network traffic (Rust)". Post on a weekday morning (US time). Be present in the comments and answer honestly.
5. **Reddit:** r/rust, r/netsec (check their rules), r/programming.
6. **LinkedIn:** short post for recruiters with the GIF and one-liner.
7. **Blog post (optional, high value):** "How I made a lock-free packet recorder in Rust" or "Delta-of-delta encoding for packet timestamps". Technical write-ups travel well.
8. **After launch:** respond to issues quickly, fix the first reported bugs, add a "Roadmap" section.

---

## 29. Rules to actually finish

1. **Decision is made.** No new project ideas until `v0.1.0` is tagged.
2. **Scope is frozen** to the Must-have list. New ideas go in the Stretch section only.
3. **Ship vertical slices.** Get replay to parse to store to query to a crude UI working end to end by about day 14, then improve each piece.
4. **Commit daily.** A green commit streak keeps momentum visible.
5. **Test as you go.** Tests written later never get written.
6. **Benchmark early.** Measure at the end of each week, not only at the end.
7. **Time-box rabbit holes.** If something takes more than a day over plan, use the simpler option and note it in "what I'd do next".
8. **Week 4 is sacred** for demo, docs, and launch.
9. **Be honest in every claim.** Honest limitations make you look more senior, not less.
10. **Done beats perfect.**

---

## 30. Master checklist

### Foundations
- [ ] Rust toolchain, workspace, CI skeleton
- [ ] pcap reader and live capture
- [ ] SPSC ring buffer with loom, Miri, stress tests
- [ ] Zero-copy parser (Eth, VLAN, IPv4, TCP, UDP, DNS)
- [ ] Golden tests vs tshark, proptest, fuzzing

### Engine
- [ ] Flow table with TCP state, RTT, retransmit heuristic, eviction
- [ ] Block builder and encoders (delta-of-delta, dictionary, RLE)
- [ ] Segment files with footer index, CRC, recovery
- [ ] Time-window query with filters and block skipping
- [ ] Multi-resolution pre-aggregated buckets
- [ ] Retention and segment rotation

### Product
- [ ] Query server with binary responses
- [ ] Canvas2D timeline with zoom, pan, scrub
- [ ] Window inspector (top talkers and flows)
- [ ] Filters, packet table, health bar
- [ ] Incident detectors and markers
- [ ] Live mode over WebSocket

### Proof
- [ ] Criterion benchmarks with recorded hardware
- [ ] `docs/benchmarks.md` with reproduce commands
- [ ] Scenario scripts (SYN flood, netem loss)
- [ ] 30-second GIF
- [ ] README with limitations and comparison
- [ ] Resume bullets filled from real numbers

### Launch
- [ ] `v0.1.0` tagged with release binary
- [ ] GitHub, X, Hacker News, Reddit, LinkedIn posts
- [ ] Interview questions rehearsed out loud

---

## 31. Glossary

| Term | Meaning |
|---|---|
| **pcap** | Packet capture file format and the libpcap library |
| **snaplen** | Maximum bytes captured per packet |
| **SPSC** | Single-producer, single-consumer |
| **Lock-free** | Progress guaranteed without mutex locks, using atomics |
| **False sharing** | Two threads modifying different variables on the same cache line, causing slowdown |
| **Acquire/Release** | Memory orderings that create a happens-before edge between a publish and its observer |
| **Zero-copy parsing** | Interpreting bytes in place without copying or allocating |
| **CSR / SoA** | Compressed Sparse Row / Structure of Arrays (data-oriented layouts) |
| **Columnar storage** | Storing each field contiguously rather than row by row |
| **Delta-of-delta** | Encoding the difference between successive differences |
| **Zigzag / varint** | Signed-to-unsigned mapping and variable-length integer encoding |
| **Sparse index** | Index with one entry per block instead of per row |
| **EWMA** | Exponentially weighted moving average |
| **RTT** | Round-trip time |
| **Karn's rule** | Do not use retransmitted segments for RTT samples |
| **SYN flood** | Many connection attempts that never complete |
| **RST storm** | Burst of TCP reset packets |
| **loom** | Rust tool that explores thread interleavings to check concurrent code |
| **Miri** | Rust interpreter that detects undefined behavior |
| **AF_XDP / DPDK** | High-performance packet I/O paths bypassing most of the kernel stack |

---

*Final reminder: your edge is not the idea, it is the finished, honest, well-measured execution. Build it, measure it, ship it.*