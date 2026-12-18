# Domain 24: Skills Gap Self-Assessment (Diagnostic)

> **Status:** Awaiting builder responses. Answer Q1–Q25 concisely (honest "don't know" or 1–2 sentences per question is ideal). Once answered, we will generate your 0–5 competency matrix, calibrated timeline (4 weeks vs 6–8 weeks), targeted study hours, and scope adjustments.

---

## Scoring Rubric (used after you answer)

| Score | Meaning |
|---|---|
| **0** | Unfamiliar / never used |
| **1** | Heard the concept, cannot explain or implement without heavy lookup |
| **2** | Can write basic code with docs/compiler guidance; shaky on edge cases |
| **3** | Solid working grasp; can implement core mechanics and spot common bugs |
| **4** | Strong; understands tradeoffs, memory/perf implications, and failure modes |
| **5** | Production depth; can design, debug subtle bugs, and defend in a senior interview |

---

## The 25 Diagnostic Questions

### Part 1 — Rust (Target minimum for v1: 2–3)
1. **Borrowing & slices:** Suppose a parser function has signature `fn parse_ipv4(buf: &[u8]) -> Result<Ipv4View<'_>, ParseError>`. What does the `'_` lifetime tie together, and why can't `Ipv4View<'a>` outlive `buf`?
2. **Ownership & move semantics:** In `ring.try_push(v: T) -> Result<(), T>`, why does returning `Err(v)` on a full ring exist in Rust instead of returning `bool`?
3. **`unsafe` & `MaybeUninit`:** In the SPSC ring sketch in [about.md](about.md#L278-L335), why does the buffer hold `UnsafeCell<MaybeUninit<T>>` instead of `Vec<T>` or `Vec<Option<T>>`? What happens if you drop an uninitialized `MaybeUninit<T>` vs an initialized one?
4. **Arithmetic & error handling:** In Rust debug vs release builds, what happens if `seq + payload_len` overflows a `u32`, and how do `checked_add`, `saturating_add`, and `wrapping_add` differ?

### Part 2 — Computer Architecture (Target minimum for v1: 2–3)
5. **Cache lines & false sharing:** On your x86-64 `i5-13420H`, a cache line is typically 64 bytes. Why does putting `head: AtomicUsize` and `tail: AtomicUsize` right next to each other inside a struct hurt multi-threaded ring throughput, and how does `#[repr(align(64))]` fix it?
6. **Data layout (AoS vs SoA):** Why does storing 65,536 `PacketMeta` structs as 12 separate column arrays (Structure of Arrays) help both compression and filtered scans compared to `Vec<PacketMeta>` (Array of Structs)?
7. **Endianness:** Network headers are big-endian (network byte order), while x86-64 is little-endian. If bytes `[0x00, 0x50]` represent a TCP destination port on the wire, what port number is that, and what bug happens if you reinterpret those two bytes as a native `u16` pointer cast?

### Part 3 — OS & Networking Fundamentals (Target minimum for v1: 2–3)
8. **Packet capture path:** When `libpcap` captures packets on Linux, why can packets still be dropped *before* your Rust code even reads them, and what two knobs (`snaplen`, kernel buffer size / `SO_RCVBUF` / mmap ring) affect this?
9. **Protocol encapsulation & offsets:** An Ethernet II frame carries an 802.1Q VLAN tag (`0x8100`), an IPv4 header with `IHL = 6`, and a TCP header with `Data Offset = 8`. At what byte offset from the start of the frame does the TCP payload begin?
10. **TCP state & wraparound:** A TCP stream transfers 5 GB over one connection (`u32` sequence space is ~4.29 GB). Why is `if seq < max_seq` broken as a retransmission check, and how do you compare two `u32` sequence numbers across wraparound?
11. **NIC offloads & capture point:** Why can a `tcpdump`/`libpcap` capture taken *on the sending host* show a 4,000-byte TCP packet (larger than the 1500-byte Ethernet MTU) and "bad" TCP checksums?

### Part 4 — Concurrency & Lock-Free Programming (Target minimum for v1: 2–3)
12. **Memory ordering:** In an SPSC ring buffer, why is `Ordering::Relaxed` sufficient for the producer loading its own `head`, why is `Release`/`Acquire` needed between producer `head.store` and consumer `head.load`, and why would pure `Relaxed` fail even on x86-64 (Hint: think compiler reordering + ARM portability)?
13. **Backpressure:** In NetChronos, if the writer/disk thread stalls for 200 ms and the SPSC ring fills up, why must the capture thread drop packets and increment a counter instead of sleeping/blocking on a condvar or channel?
14. **Verification tools:** What distinct class of bugs does **Miri** catch that **`loom`** does not, and vice versa?

### Part 5 — Data Structures (Target minimum for v1: 3)
15. **Power-of-two ring masking:** Why does `i & (cap - 1)` only work as a wrap operation when `cap` is a power of two, and what breaks if `head` and `tail` wrap vs keep monotonic `usize` counters?
16. **Flow table under attack:** If NetChronos tracks active TCP flows in a `HashMap<FlowKey, FlowState>`, what happens to memory and hash lookup latency during a 200k pps SYN flood with spoofed random source IPs/ports? Name two concrete defenses.

### Part 6 — Databases & Storage (Target minimum for v1: 2–3)
17. **Columnar encodings:** Given monotonically rising packet timestamps in microseconds `[1000000, 1001000, 1002010, 1003005]`, write out the first differences and the **delta-of-delta** values. Why do zigzag + LEB128 varint pack delta-of-delta much smaller than raw `u64`s?
18. **Zone maps / sparse index:** Suppose a segment has 1,000 blocks, each storing `(ts_min, ts_max, file_offset, flag_summary)`. How do you find all `RST` packets in `[t0, t1]` without reading timestamps from blocks outside the window or blocks without `RST`?
19. **Crash recovery & `mmap`:** If NetChronos crashes mid-segment *before* writing the segment footer/trailer, how do block headers + CRCs let you recover sealed blocks? Also: name one hazard of using `mmap` for a storage engine that writes or handles IO errors.

### Part 7 — Web Frontend & Visualization (Target minimum for v1: 3)
20. **Canvas2D vs WebGPU:** Why is Canvas2D usually preferable to WebGPU for NetChronos v1's timeline strip, and what is the real bottleneck when a user zooms out over 50M packets?
21. **Binary wire protocol:** If `/api/buckets` returns little-endian `u32` arrays directly to the browser as an `ArrayBuffer`, what alignment rule must hold before wrapping an offset inside that buffer with `new Uint32Array(buf, byteOffset, length)`?
22. **Interactive scrubbing UX:** When a user drags a timeline scrubber at 60+ events/sec, what three frontend techniques keep the UI responsive and prevent out-of-order responses from overwriting newer views?

### Part 8 — Testing & Benchmarking (Target minimum for v1: 2–3)
23. **Parser safety & fuzzing:** Why are unit tests alone insufficient for a binary packet parser, and what does coverage-guided fuzzing (`cargo-fuzz`) explore that random `proptest` inputs often miss?
24. **Coordinated omission & laptop noise:** When benchmarking NetChronos on your i5-13420H laptop, name two hardware/OS effects that skew latency/throughput numbers, and explain what "cold vs warm page cache" means for query benchmarks.
25. **Differential & golden testing:** How do golden tests against `tshark -T fields` and differential tests (indexed query vs brute-force scan) catch subtle bugs that ordinary round-trip tests miss?

---

## How to Submit Your Answers
Reply anytime with:
`D24 answers: 1. ... 2. ... ... 25. ...`
(Short bullets or "idk" for anything you don't know are encouraged — accurate calibration beats guessing.)

