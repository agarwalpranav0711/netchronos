# Domain 4 Research: Header-Only TCP Behavior Analysis for NetChronos

**Document ID:** D04-tcp-behavior-analysis  
**Date:** 2026-12-14  
**Target System:** NetChronos (`nc-parse`, `nc-flow`, `nc-store`, `nc-detect`)  
**Primary Baseline Audited:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (especially Sections 8, 10, 11, 12, 14)

---

## Epistemic Legend & Source Basis

Every technical statement in this dossier separates verified ground truth from engineering judgment:
- **`[FACT]`**: Directly verified against primary standards (RFCs), Wireshark source/documentation (`epan/dissectors/packet-tcp.c`), Linux kernel networking behavior, or `about.md`. Confidence is tagged `HIGH`, `MEDIUM`, or `LOW`.
- **`[OPINION]`**: Engineering interpretation, risk assessment, or tradeoff analysis derived from facts.
- **`[RECOMMENDATION]`**: Concrete design, code-level change, or testing prescription for NetChronos.

### Verified Primary & Secondary Sources (2026-12-14)
1. **RFC 9293** — *Transmission Control Protocol (TCP)* (August 2022, obsoletes RFC 793; Section 3.3.1 `SEG.LEN` for SYN/FIN, Section 3.8.4 Keep-Alives, Section 3.8.6 Window & Delayed ACK rules).
2. **RFC 1982** — *Serial Number Arithmetic* (August 1996; 32-bit sequence space comparison & `2^(SERIAL_BITS - 1)` boundary).
3. **RFC 6298** — *Computing TCP's Retransmission Timer* (June 2011; `SRTT`, `RTTVAR`, `RTO`, Karn's algorithm, 1 s floor).
4. **RFC 7323** — *TCP Extensions for High Performance* (September 2014, obsoletes RFC 1323; Timestamps `TSval`/`TSecr`, PAWS, RTTM, Section 4.3 delayed-ACK timestamp echo rule).
5. **RFC 2018** — *TCP Selective Acknowledgment Options* (October 1996; SACK option Kind 5, left/right block edges).
6. **RFC 5681** — *TCP Congestion Control* (September 2009; DupACK & Fast Retransmit / Fast Recovery).
7. **RFC 8985** — *The RACK-TLP Loss Detection Algorithm for TCP* (February 2021; time-based loss detection & Tail Loss Probe `PTO ≈ 2 × SRTT`).
8. **Wireshark User's Guide (Section 7.5: TCP Analysis) & `epan/dissectors/packet-tcp.c`** (`tcp_analyze_sequence_number`, `LT_SEQ`/`GT_SEQ`, `TCP_A_*` flags, `nextseq`, `maxseqtobeacked`, `lastack`, `lastnondupack`, `dupacknum`, `ts_first_rtt`/`iRTT`).
9. **Linux Kernel Networking (`AF_PACKET`, TSO/GSO/GRO/LRO, IPv4 BIG TCP, `TCP_RTO_MIN`)** — LWN / kernel docs / `tcpdump`/`libpcap` interactions (`tot_len == 0` in Linux 6.3+ IPv4 BIG TCP, `TCP_RTO_MIN = 200 ms`, deferred TX checksums).

---

## Section A — Explicit Critique of `about.md` (Sections 8, 10, 11, 14)

`[FACT]` (`HIGH`) Reading [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) Sections 8, 10, 11, and 14 reveals **seven concrete bugs and design gaps** in the draft TCP analysis pipeline that will cause silent corruption on real Linux captures, Wireshark test fixtures, and mid-stream traffic.

### A.1 Bug 1: `payload_len: u16` + `snaplen = 128` + Section 10's "Trust the Minimum" Rule
- **Where in `about.md`:**
  - Section 8 (L222): `snaplen = 128` bytes.
  - Section 10 (L374): *"Total-length field may disagree with captured length. Trust the minimum, never read out of bounds."*
  - Section 10 (L393): `pub payload_len: u16 // computed from lengths, useful for retransmission logic`.
- **Why this breaks in two opposite ways:** `[FACT]` (`HIGH`)
  1. **Normal >128B Packets Destroyed:** If the parser applies `min(ip_total_len, caplen)` to compute `payload_len`, every standard 1,500-byte TCP segment captured with `snaplen = 128` gets `payload_len ≈ 128 - 14 - 20 - 20 = 74` bytes instead of `1446` bytes. That immediately breaks `max_seq_end = seq + payload_len` and ACK matching (`ack == seq + payload_len`), turning every subsequent segment into a false retransmit or sequence gap.
     - *Distinction:* Buffer **bounds checks** (preventing OOB panics when reading headers) must use `caplen` (`slot.data[..caplen]`). Protocol **TCP sequence length** must use `ip_tot_len` (or `wire_len` in TSO/BIG TCP), **never** `caplen`.
  2. **TSO / GSO / Linux BIG TCP Overflow & `tot_len == 0` Rejection:**
     - With standard Linux TSO/GRO (`≤ 64 KiB`), `ip_tot_len` can be up to `65535` (`tcp_payload_len` up to `65495`, fitting `u16`).
     - With **Linux IPv4 BIG TCP** (introduced in Linux kernel 6.3; LWN/kernel docs) or certain pre-segmentation `AF_PACKET` TX skbs, IPv4 cannot encode lengths `> 65535` in its 16-bit `tot_len` field, so **the kernel sets `iph->tot_len = 0`** and passes true length via `skb->len` (`wire_len` in `libpcap`) `[FACT]` (`HIGH`).
     - A parser obeying Section 10 L374 (`min(0, caplen)`) sees `ip_tot_len = 0 < ip_hdr_len` and rejects **100% of outgoing BIG TCP super-packets** as `BadHeaderLen` or `TooShort`. Conversely, deriving `payload_len` from `wire_len` (`128 KiB–512 KiB`) **overflows `payload_len: u16`** (max `65,535`)!
- `[RECOMMENDATION]` Widen `PacketMeta.payload_len` to `u32`, separate slice-bounds safety (`caplen`) from wire-length math (`ip_tot_len`, falling back to `wire_len` when `ip_tot_len == 0 && wire_len > l2 + l3 + l4`), and verify Ethernet 60-byte minimum frame padding is never counted as TCP payload when `ip_tot_len > 0`.

### A.2 Bug 2: `max_seq_end` Ignores `SYN` and `FIN` Consuming Sequence Space (`SEG.LEN`)
- **Where in `about.md`:** Section 11 (L425, L436, L440):
  - `max_seq_end: [u32; 2] // highest seq + payload_len seen, per direction`
  - *"for a data-carrying TCP packet (`payload_len > 0`), if its sequence number is less than the highest sequence end already seen..."*
  - *"the ACK number equals seq plus payload length"*
- **Why this fails:** `[FACT]` (`HIGH`) Under **RFC 9293 Section 3.3.1 / 3.4**, `SYN` and `FIN` each consume **1 sequence number** (`SEG.LEN = payload_len + (SYN ? 1 : 0) + (FIN ? 1 : 0)`).
  1. `SYN` packets normally have `payload_len == 0` (except TCP Fast Open, RFC 7413, where `SYN` carries payload too). Ignoring `SYN` means dropped/retransmitted `SYN` packets are **never detected as retransmissions**, and `max_seq_end` is not initialized at `ISN + 1`.
  2. `FIN` packets with `payload_len == 0` are ignored as retransmissions even if a `FIN` is lost and retried 3 times.
  3. Data-to-ACK matching (`ack == seq + payload_len`) fails on `SYN`/`FIN` segments because peer ACKs `seq + payload_len + 1`.

### A.3 Bug 3: Uninitialized `max_seq_end: [0, 0]` False-Flags 50% of Mid-Stream Flows
- **Where in `about.md`:** Section 11 (L425, L436): `max_seq_end: [u32; 2]` has no `initialized` flag or `Option<u32>`.
- **Why this fails:** `[FACT]` (`HIGH`) In Rust, if `max_seq_end[dir]` starts at `0`, consider the **very first packet** of a mid-stream flow (capture started after handshake) whose ISN/seq happens to have bit 31 set, e.g. `seq = 0x9000_0000`:
  - `0x9000_0000u32.wrapping_sub(0) as i32` evaluates to `-1_879_048_192 < 0` → **`true`!**
  - Because `0` is a valid TCP sequence number, `0` cannot act as an uninitialized sentinel. **Roughly 50% of all random 32-bit ISNs** (`0x8000_0000..=0xFFFF_FFFF`) trigger a bogus retransmission on the first packet of any mid-stream flow direction!

### A.4 Bug 4: Keepalives & Zero-Window Probes Classified as Retransmissions
- **Where in `about.md`:** Section 11 (L436-438).
- **Why this fails:** `[FACT]` (`HIGH`) Per **RFC 9293 Section 3.8.4** (and RFC 1122), TCP keepalives transmit `SEG.SEQ = SND.NXT - 1` with either 0 bytes (Linux default) or **1 garbage octet** (legacy/configurable stacks). A 1-byte keepalive has `payload_len == 1 > 0` and `seq == max_seq_end - 1`, so `(seq.wrapping_sub(max_seq_end) as i32) == -1 < 0`. `about.md`'s rule classifies **every 1-byte keepalive** and **1-byte zero-window probe** (if probing unacknowledged/retransmitted byte) as a retransmission, turning long-lived idle connections (SSH, DB pools, gRPC) into noisy false positives.

### A.5 Bug 5: Out-of-Order, Fast Retransmit, and Spurious Retransmit Conflation
- **Where in `about.md`:** Section 11 (L436-438, L446): single `is_retransmit` boolean, no reverse-flow `last_ack` / `dup_ack_count` / `window` / `max_seq_time` tracking.
- **Why this fails:** `[OPINION]` (`HIGH`) Multi-path ECMP routing, NIC RSS across rings, and Wi-Fi L2 retries routinely reorder packets by `< 1–3 ms`. Without distinguishing `OutOfOrder`, `DupAck`, `FastRetransmit`, and `SpuriousRetransmit`, Section 14's `RETRANSMIT SPIKE` detector cannot separate benign reordering from real packet loss, and Section 11's `Flow` struct lacks the fields required to even *implement* Section 11's own prose (e.g., matching data-to-ACK RTT and Karn's exclusion!).

### A.6 Bug 6: Naive `wrapping_sub(...) as i32 < 0` Symmetry Trap at Exactly `2 GiB`
- **Where in `about.md`:** Section 11 (L436): `seq.wrapping_sub(max) as i32 < 0`.
- **Why this fails:** `[FACT]` (`HIGH`) When `max - seq == 0x8000_0000` (`2^31 = 2 GiB`), `(a.wrapping_sub(b) as i32) < 0` returns `true` for **both** `lt(a, b)` and `lt(b, a)` because `0x8000_0000u32 as i32 == i32::MIN < 0`. Under **RFC 1982 Section 3.2**, an exact `2^(31)` distance is undefined (neither `<` nor `>`). See Section C for the exact 2-instruction fix.

### A.7 Bug 7: Handshake RTT Bias, 5-Tuple Reuse, & Incident Ratio Flaws
- **Where in `about.md`:** Section 11 (L426, L440), Section 14 (L560, L562).
  1. `syn_ts: Option<u64>` ignores `SYN` retransmissions (violating Karn's rule on handshake RTT!) and only measures `SYN -> SYN-ACK` (server-side captures measure `~10–50 µs` local stack turnaround, not network RTT!).
  2. No handling of **5-tuple port reuse** (`TIME_WAIT` recycling / rapid short connections on same `(ip, port)` pair): a second `SYN` with a new random ISN inherits stale `max_seq_end` from the prior closed flow.
  3. Section 14 L562 `retransmits / data_packets > threshold` is skewed by TSO (1 TSO TX super-packet = 45 wire segments, so 1 wire retransmit / 1 TSO super-packet = 50% packet ratio!). Use **byte-weighted** ratio alongside packet ratio, excluding keepalives and OOO.
  4. Section 14 L560 `SYN-ACK/ACK completion ratio < R` triggers false SYN-flood incidents under asymmetric routing and misinterprets SYN cookies.

---

## Section B — How Wireshark (`epan/dissectors/packet-tcp.c`) Implements TCP Analysis

`[FACT]` (`HIGH`) Verified via Wireshark User's Guide Section 7.5 and `epan/dissectors/packet-tcp.c` (`tcp_analyze_sequence_number`). When `"Analyze TCP sequence numbers"` is enabled (default), Wireshark processes packets strictly in arrival order and maintains a per-conversation `struct tcp_analysis` with two directional `tcp_flow_t` structs (`fwd` = sender of current packet, `rev` = peer).

### B.1 Core State Tracked in `packet-tcp.c`
| Field (`tcp_flow_t` / `tcp_analysis`) | Meaning in `packet-tcp.c` | Purpose |
|---|---|---|
| `nextseq` | Highest `seq + seg_len` seen so far (`fwd`) | Expected next sequence number (advances monotonically via `GT_SEQ`) |
| `nextseqtime` / `nextseqframe` | Capture timestamp & frame of `nextseq` setter | Delta-time baseline for Out-of-Order (`< 3 ms` or `< iRTT`) |
| `maxseqtobeacked` | Highest contiguous sequence number received (`fwd`) | Detects missing capture segments (`TCP_A_ACK_LOST_PACKET` when peer ACKs past it) |
| `lastack` / `lastacktime` | Most recent `ack` value & timestamp (`fwd`) | Detects DupACKs, Fast Retransmits (`< 20 ms`), Spurious Retransmits |
| `lastnondupack` | Frame number of last non-duplicate ACK | Resets DupACK tracking (`dupacknum = 0`) |
| `dupacknum` | Consecutive DupACK counter (`rev`) | Fast Retransmit check (`>= 2` or `>= 3` depending on SACK/MSS) |
| `window` | Last advertised receive window (`fwd`/`rev`) | Distinguishes Window Updates from DupACKs & detects Zero Window |
| `ts_first_rtt` (`iRTT`) | Initial RTT measured during 3-way handshake | Dynamic threshold replacing static `3 ms` OOO fallback when handshake seen |
| `valid_bif` | Bytes-in-flight tracking flag | Cleared on missing capture packets (`LOST_PACKET`) |

Modular comparison macros in `packet-tcp.c` use signed 32-bit wraparound arithmetic:
`LT_SEQ(x, y)` as `((int32_t)((x) - (y)) < 0)`, `GT_SEQ(x, y)` as `LT_SEQ(y, x)`, `LE_SEQ`, `GE_SEQ`, `EQ_SEQ`.

### B.2 Exact Flag Conditions & Evaluation Order (`tcp_analyze_sequence_number`)
Wireshark evaluates flags in a strict precedence cascade (`if / else if`) so a keepalive or spurious retransmission is not misclassified as a generic retransmission `[FACT]` (`HIGH`):

1. **`TCP_A_KEEP_ALIVE` (`0x0008`) — Checked FIRST before Retransmission/OOO:**
   - `(seglen == 0 || seglen == 1)`
   - `seq == fwd->nextseq - 1` (wrapped)
   - `(flags & (TH_SYN | TH_FIN | TH_RST)) == 0`
   - *Rationale:* Prevents RFC 1122/9293 1-byte keepalives from poisoning retransmission metrics.
2. **`TCP_A_ZERO_WINDOW_PROBE` — Checked before Retransmission:**
   - `seglen == 1`
   - `seq == fwd->nextseq` (advancing 1 byte into closed window)
   - `rev->window == 0` (peer advertised zero window)
   - `(flags & (TH_SYN | TH_FIN | TH_RST)) == 0`
3. **`TCP_A_KEEP_ALIVE_ACK` (`0x0100`) & `TCP_A_DUPLICATE_ACK` (`0x0010`) — Pure ACK Checks:**
   - **Keep-Alive ACK:** `seglen == 0`, `seq == fwd->nextseq`, `ack == fwd->lastack`, `(flags & (SYN|FIN|RST)) == 0`, and reverse flow's last segment was `TCP_A_KEEP_ALIVE` (with window unchanged).
   - **Duplicate ACK (`TCP_A_DUPLICATE_ACK`):**
     - `seglen == 0` (pure ACK)
     - `(flags & (TH_SYN | TH_FIN | TH_RST)) == 0`
     - `ack == fwd->lastack` (cumulative ACK did not advance)
     - `(window == fwd->window)` **OR** valid SACK option present (because SACK DupACKs explicitly signal new out-of-order arrivals even if window changes or matches)
     - `fwd->lastnondupack != 0` (stream already tracking ACKs)
     - When NOT a DupACK: `fwd->lastnondupack = frame_num; fwd->dupacknum = 0;`
4. **Backward Sequence Number Cascade (`LT_SEQ(seq, fwd->nextseq)` AND `(seglen > 0 || SYN || FIN)` AND NOT Keep-Alive):**
   - **4a. `TCP_A_SPURIOUS_RETRANSMISSION` (`0x4000`):**
     - `(flags & (TH_SYN | TH_FIN)) == 0` and `seglen > 0`
     - Reverse `lastack` is initialized and `LE_SEQ(seq + seglen, rev->lastack)` (the **entire** segment `[seq, seq+seglen)` falls at or below bytes already cumulatively ACKed by the receiver!).
   - **4b. `else if` `TCP_A_FAST_RETRANSMISSION` (`0x0400`):**
     - `rev->dupacknum >= 2` (Wireshark uses `>= 2` DupACKs—or `> 2` MSS jumped—because 1 initial ACK + 2 DupACKs = 3 ACKs with same `ack` number, or capture missed 1 DupACK!)
     - `seq == rev->lastack` (retransmitting the exact missing edge the peer is asking for)
     - `delta(pkt.ts - rev->lastacktime) < 20 ms` (`20_000_000 ns`)
     - *Note:* Supersedes `OUT_OF_ORDER` and `RETRANSMISSION`.
   - **4c. `else if` `TCP_A_OUT_OF_ORDER` (`0x0200`):**
     - `seq != fwd->nextseq`
     - `delta(pkt.ts - fwd->nextseqtime) < ooo_thres`, where `ooo_thres` is **`iRTT`** (`ts_first_rtt`) if the 3-way handshake was captured, else **`3 ms`** (`3_000_000 ns`) hardcoded fallback.
     - *Known Wireshark Pitfall:* On 10GbE LANs (`RTT < 1 ms`) or Wi-Fi/L2 retries (`< 3 ms`), true fast RTO/TLP retransmissions under 3 ms get **mislabeled as Out-of-Order** when `iRTT` wasn't seen!
   - **4d. `else` `TCP_A_RETRANSMISSION` (`0x0001`):**
     - Default fallback when `LT_SEQ(seq, fwd->nextseq)` holds and none of 4a–4c triggered.
5. **Forward Sequence Gap Checks (`TCP_A_LOST_PACKET` / `TCP_A_ACK_LOST_PACKET`):**
   - `GT_SEQ(seq, fwd->nextseq)` (when `fwd` already initialized) → `[TCP Previous segment not captured]`.
   - `GT_SEQ(ack, rev->maxseqtobeacked)` → `[TCP ACKed unseen segment]`.

### B.3 Comparison: Wireshark vs. NetChronos v1
| Capability | Wireshark (`packet-tcp.c`) | NetChronos v1 Target | Decision |
|---|---|---|---|
| Evaluation order (`Keepalive` → `Spurious` → `FastRetx` → `OOO` → `Retx`) | Full cascade | Adopt core cascade | **ADOPT** (essential to avoid FP!) |
| `nextseq` tracking with `SYN`/`FIN` `+1` | Yes | Yes (`SEG.LEN`) | **ADOPT** |
| `DupACK` + `FastRetx` (`< 20 ms`) | Yes (tracks per-packet list + window + SACK) | Track `last_ack`, `window`, `has_sack`, `dup_ack_count`, `last_ack_ts` | **ADOPT** (compact O(1) fields) |
| `OOO` (`< min(iRTT, 3ms)` or `iRTT`) | `iRTT` if handshake seen, else `3 ms` | Use `iRTT` if seen (clamped `[100µs, 50ms]`), else `3 ms` | **ADOPT (improved)** |
| Full `tcp_acked` per-segment history list | Unbounded per-flow frame list | Fixed O(1) per-flow state (no heap list on hot path!) | **REJECT heap list** (O(1) memory) |
| `Lost Packet` / `Acked Unseen` flag | Yes | Track capture-gap flag (`gap_detected`) to mute FP incidents | **ADOPT lightweight bit** |

---

## Section C — Sequence Number Wraparound & Safe Modular Arithmetic (RFC 1982 / RFC 9293)

`[FACT]` (`HIGH`) TCP sequence and acknowledgment numbers live in $\mathbb{Z}_{2^{32}}$ (`0..=4_294_967_295`).

### C.1 RFC 1982 Rules & Exact Rust Implementation
Per **RFC 1982 Sections 3.1–3.2** (`SERIAL_BITS = 32`, modulus $2^{32}$, half-space $2^{31} = \text{0x8000\_0000} = 2\text{ GiB}$):
- **Addition:** $s' = (s + n) \bmod 2^{32}$ is only well-defined for $0 \le n < 2^{31}$ (no single TCP segment or window can exceed `2 GiB - 1`—and even RFC 7323 max scaled window is `1 GiB` = `65535 << 14 ≈ 1.07 GiB`).
- **Comparison:** `s1 < s2` holds **if and only if** `s1 != s2` AND the forward modular distance `(s2 - s1) mod 2^32 < 2^31`.
- **Exact Rust helpers (fixing `about.md` Section 11's `wrapping_sub as i32 < 0` symmetry bug at `2^31`):**
```rust
#[inline]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    let d = b.wrapping_sub(a);
    d > 0 && d < 0x8000_0000
}

#[inline]
pub const fn seq_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < 0x8000_0000
}

#[inline]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}
```
**Proof of boundary behavior at `gap = 0x8000_0000` (`2 GiB`):**
- `about.md`'s `(a.wrapping_sub(b) as i32) < 0`: For `a = 0, b = 0x8000_0000`, `0u32.wrapping_sub(0x8000_0000) as i32 == i32::MIN < 0` (`true`), AND `0x8000_0000u32.wrapping_sub(0) as i32 == i32::MIN < 0` (`true`) — **antisymmetry fails!**
- `seq_lt(a, b)` above: At `d = 0x8000_0000`, `d < 0x8000_0000` is `false` in **both** directions, preserving strict partial ordering per RFC 1982.

### C.2 When `>= 2 GiB` Gaps Break Modular Arithmetic
`[FACT]` (`HIGH`) Modular arithmetic **cannot** distinguish a segment 2.1 GiB *ahead* from a segment 2.1 GiB *behind*. How fast does TCP cross `2 GiB`?
- **1 Gbps:** `2 GiB / 125 MB/s ≈ 17.2 s`
- **10 Gbps:** `2 GiB / 1.25 GB/s ≈ 1.72 s`
- **100 Gbps:** `2 GiB / 12.5 GB/s ≈ 172 ms`
If NetChronos drops `>= 2 GiB` of a bulk flow in the kernel/ring buffer, or if an idle connection has an old stray/forged packet or capture pause spanning `>= 2 GiB` of uncaptured transfer, `seq_lt(seq, max_seq_end)` inverts!
- `[RECOMMENDATION]` Because a valid TCP window cannot exceed `1 GiB` (`RFC 7323` max window scale shift = 14 → `65535 << 14 = 1,073,725,440 < 1 GiB`), any **legitimate** retransmission or out-of-order segment satisfies `0 < max_seq_end.wrapping_sub(seq) <= 0x4000_0000` (`1 GiB`, or practically `<= 64 MiB`). If `max_seq_end.wrapping_sub(seq)` falls in `[0x4000_0000, 0x8000_0000)` (`1–2 GiB` behind), treat it as a **desynced / wrap-gap jump** (`reset max_seq_end = seq_end; flag FlowDesync`), **NOT** a retransmission!

### C.3 `SEG.LEN` Rule (RFC 9293 Section 3.3.1)
`[FACT]` (`HIGH`) Every sequence progression and ACK-matching formula MUST compute:
```rust
let seg_len: u32 = payload_len
    + u32::from((tcp_flags & TCP_SYN) != 0)
    + u32::from((tcp_flags & TCP_FIN) != 0);
let seq_end = seq.wrapping_add(seg_len);
```
Note: `RST` does **not** consume sequence space (`SEG.LEN = 0` unless carrying data, which RFC 9293 notes is rare/diagnostic; ignore payload on RST for sequence advancement). TCP Fast Open (`RFC 7413`) allows `SYN` + data simultaneously, which `payload_len + syn_bit` handles automatically.

---

## Section D — TCP Options & Timing Dynamics (SACK, Delayed ACKs, Timestamps, Karn, RTO, RACK-TLP)

### D.1 SACK (RFC 2018) & TCP Options Within `snaplen = 128`
`[FACT]` (`HIGH`)
- **Option Formats:**
  - `Kind = 0` (EOL, 1 byte, end of options list), `Kind = 1` (NOP, 1 byte padding).
  - `Kind = 4, Len = 2`: **SACK-Permitted** (handshake `SYN` / `SYN-ACK`).
  - `Kind = 5, Len = 2 + 8*k`: **SACK** (`k` blocks of `(left_edge: u32, right_edge: u32)` in network byte order; max `k = 4` without Timestamps, max `k = 3` when paired with 12-byte Timestamps inside TCP's 40-byte options ceiling).
  - `Kind = 8, Len = 10`: **Timestamps** (`TSval: u32`, `TSecr: u32`).
- **Header Budget Check vs `snaplen = 128` (`about.md` Section 8):**
  - `14B (Eth) + 20B (IPv4) + 60B (max TCP) = 94B` (fits inside `128B`).
  - `18B (Eth+802.1Q) + 20B (IPv4) + 60B (max TCP) = 98B` (fits inside `128B`).
  - `14B (Eth) + 60B (max IPv4 w/ 40B opts) + 60B (max TCP) = 134B` → **truncates last 6 bytes of TCP options at `snaplen = 128`**! (Rare in practice since IPv4 options are almost never 40B, unless IP-in-IP/GRE or QinQ + IP opts; `snaplen = 160` eliminates this completely for negligible ring memory cost if slots are 256B, or keep `128B` and bound options parsing strictly by `min(tcp_hdr_len, caplen - tcp_offset)`).
- **Impact on Analysis:**
  - When a receiver has SACK enabled and loses 1 segment while receiving subsequent segments, its ACKs hold the cumulative `ack` steady while updating SACK blocks. Even if `window` happens to change slightly or stay constant, `seglen == 0 && ack == last_ack && has_sack` is a **high-confidence DupACK** indicator.
  - Conversely, SACK tells us *which* range above cumulative `ack` already arrived (`SACK_left..SACK_right`). Without storing SACK blocks per flow, NetChronos cannot distinguish a *redundant* retransmit of an already-SACKed block from a needed retransmit — an explicit documented limitation if we only store `has_sack: bool`.

### D.2 Delayed ACKs (RFC 9293 / RFC 5681 / RFC 1122)
`[FACT]` (`HIGH`)
- **Spec:** Receiver **SHOULD** generate an ACK for at least every second full-sized segment, and **MUST NOT** delay an ACK excessively (`< 0.5 s` / `500 ms` per RFC 9293 Section 3.8.6.3 & RFC 1122 Section 4.2.3.2).
- **OS Defaults:** Linux typically uses dynamic delayed ACKs starting around `40 ms` (`TCP_DELACK_MIN`, up to `200 ms` `TCP_ATO_MAX`); Windows uses `40–200 ms` (configurable via `TcpAckFrequency`/`TcpDelAckTicks`).
- **Passive RTT Impact:** `[OPINION]` (`HIGH`) In a request-response protocol or at the tail of a burst, a single segment triggers a delayed ACK, adding `+40 ms` to `+200 ms` onto `cap_ts(ACK) - cap_ts(DATA)`! On a `1 ms` LAN, naive Data-to-ACK RTT becomes **41 ms (41× error!)**.
  - **Mitigation:** Distinguish `iRTT` (handshake, unaffected by delayed ACK because `SYN` and `SYN-ACK` are ACKed immediately!) from `data_rtt`. For `data_rtt`, prefer **TCP Timestamps** or only sample full-window bursts / `PSH` boundaries when feasible, and treat `min` RTT per flow as closer to propagation RTT while `p99` captures queueing + delack.

### D.3 TCP Timestamps Option (RFC 7323) & Passive RTT Estimation
`[FACT]` (`HIGH`)
- **What `TSval` and `TSecr` Actually Are:** `TSval` is generated by the **sender's own local clock** (`1 Hz` to `1000 Hz` recommended by RFC 7323: modern Linux/Windows/macOS typically tick at `1000 Hz` = `1 ms`, legacy Windows 2000/XP ticked at `10 Hz` = `100 ms`, some embedded/kernel builds `250 Hz` = `4 ms`). **Two endpoints' clocks are NOT synchronized and need not share the same frequency or epoch!**
- **Critical Fallacy to Avoid:** A passive analyzer **cannot** compute `TSval(B) - TSecr(from A)`. That subtracts two incompatible clocks!
- **Valid Passive RTT Measurement with `TSval`/`TSecr` (Wall-Clock Matching):**
  1. When direction `d` sends a segment with `TSval = V` (which has NOT been seen before for `(flow, d)` — i.e. first emission of `V`), record `(V, cap_ts_sent)`.
  2. When reverse direction `!d` sends an ACK with `TSecr == V`, compute:
     `rtt_sample = cap_ts_echo - cap_ts_sent` (both in **NetChronos capture clock**!).
  3. **What it measures:** Just like `SYN -> SYN-ACK`, matching `TSval(d) -> TSecr(!d)` measures the **RTT between the capture point and host `!d`**, *plus* any delayed-ACK wait at `!d`! Why does delayed-ACK still enter? Because **RFC 7323 Section 4.3** explicitly mandates that under delayed ACKs, the receiver **SHOULD echo `TSval` from the earliest unacknowledged segment** (`TS.Recent`) `[FACT]` (`HIGH`).
  4. **Advantages over `ack == seq_end`:** Works even across coalesced ACKs, zero-length ACKs, and allows tracking **one latest `(TSval, ts)` per direction in O(1)** (Wait: if multiple `TSval` ticks occur in flight within 1 RTT, keeping a small 2–4 entry ring or tracking only the newest `TSval` when `TSval != last_tsval` and waiting for `TSecr == tracked_tsval` yields clean periodic RTT samples at ~1 sample per RTT with O(1) memory!).
  5. **TSval Ambiguity Caveat:** Under RFC 7323, a retransmitted packet carries a **fresh `TSval`**. If the original packet (`TSval = V1`) was received and delayed-ACKed with `TSecr = V1` while the retransmission had `TSval = V2`, `TSecr` **disambiguates Karn's rule**! Conversely, if a host does not update `TSval` on retransmission (buggy middlebox/stack), ambiguity returns.

### D.4 Karn's Algorithm & RTO (RFC 6298) vs Linux `TCP_RTO_MIN` & RACK-TLP (RFC 8985)
`[FACT]` (`HIGH`)
- **RFC 6298 Formulas:**
  - First RTT sample $R$: $\text{SRTT} \leftarrow R$, $\text{RTTVAR} \leftarrow R/2$, $\text{RTO} = \text{SRTT} + \max(G, 4 \cdot \text{RTTVAR})$.
  - Subsequent sample $R'$ ($\alpha = 1/8$, $\beta = 1/4$, $K = 4$):
    1. $\text{RTTVAR} \leftarrow \frac{3}{4}\text{RTTVAR} + \frac{1}{4}|\text{SRTT} - R'|$ *(must use previous SRTT)*
    2. $\text{SRTT} \leftarrow \frac{7}{8}\text{SRTT} + \frac{1}{8}R'$
    3. $\text{RTO} = \text{SRTT} + \max(G, 4 \cdot \text{RTTVAR})$
  - RFC 6298 minimum floor: `1 second` (`1000 ms`).
- **Karn's Rule (RFC 6298 / Karn & Partridge 1987):** `[FACT]` (`HIGH`) Never update `SRTT`/`RTTVAR` using an ACK covering a sequence range that was retransmitted (because an ACK could belong to the first transmission—inflating RTT—or the retransmission—underestimating RTT). When measuring data-to-ACK RTT passively without `TSval`/`TSecr` disambiguation, **clear/invalidate the active RTT probe whenever a retransmission occurs in the tracked range**.
- **Modern Reality: Linux `TCP_RTO_MIN` & RACK-TLP (RFC 8985):** `[FACT]` (`HIGH`)
  - Linux clamps RTO to **`TCP_RTO_MIN = HZ / 5 = 200 ms`** (or lower via `ip route ... rto_min`), NOT 1 second.
  - Modern Linux (4.15+ / RFC 8985) and Windows use **RACK-TLP**:
    - **TLP (Tail Loss Probe)** fires a probe after **`PTO ≈ 2 × SRTT`** (e.g., `2–40 ms`!) when tail packets go unacked—retransmitting the last segment *without* waiting 200 ms or seeing 3 DupACKs!
    - **RACK** triggers loss recovery based on elapsed time (`reorder_window`) since a *later* packet was SACKed/ACKed, rather than counting 3 DupACKs.
  - **Design Consequence:** `[OPINION]` (`HIGH`) Do **NOT** assume every retransmission without 2–3 DupACKs waited `>= 200 ms` or `>= 1 s`! On modern Linux, TLP fires in `2 × SRTT` (~`2–20 ms`), which can look temporally very close to `ooo_thres` (`3 ms`). Exposing `iRTT` as an adaptive boundary helps, and documentation must note that TLP on `<1.5 ms` LANs can trigger Wireshark's `Out-Of-Order` heuristic.

---

## Section E — Handshake RTT & Capture-Point Effects

`[FACT]` (`HIGH`) Let $C$ be the capture point, $K$ the TCP client (SYN sender), and $S$ the TCP server (SYN-ACK sender). On a symmetric path $K \leftrightarrow C \leftrightarrow S$:

```
Client (K)              Capture Point (C)              Server (S)
   |                           |                           |
   |--- SYN ------------------>| (t_syn)                   |
   |                           |--- SYN ------------------>|
   |                           |                           | (tau_S: kernel accept/SYN queue)
   |                           |<-- SYN-ACK ---------------|
   |<-- SYN-ACK ---------------| (t_synack)                |
   | (tau_K: client stack)     |                           |
   |--- ACK ------------------>| (t_ack)                   |
   |                           |--- ACK ------------------>|
```

- **Segment 1 (`Δ₁ = t_synack - t_syn`):** Measures $\text{RTT}(C \leftrightarrow S) + \tau_S$.
- **Segment 2 (`Δ₂ = t_ack - t_synack`):** Measures $\text{RTT}(C \leftrightarrow K) + \tau_K$.
- **Full Handshake RTT (`iRTT = t_ack - t_syn = Δ₁ + Δ₂`):** Measures full end-to-end RTT ($K \leftrightarrow S$ + $\tau_S + \tau_K$).

### Capture-Point Bias Matrix
| Capture Placement | What `SYN → SYN-ACK` (`Δ₁`) Measures | What `SYN-ACK → ACK` (`Δ₂`) Measures | Recommended RTT Output |
|---|---|---|---|
| **On Client Host ($C = K$)** | Full network RTT to $S$ ($+ \tau_S$) | Local OS loopback/stack latency (~10–100 µs) | `Δ₁` ≈ `iRTT` |
| **On Server Host ($C = S$)** | Local OS listen/SYN queue (~10–200 µs) | Full network RTT to $K$ ($+ \tau_K$) | `Δ₂` ≈ `iRTT` (NOT `Δ₁`!) |
| **Middlebox / SPAN Port** | Tap-to-Server RTT | Tap-to-Client RTT | `iRTT = Δ₁ + Δ₂` (keep `Δ₁`, `Δ₂` separately too!) |
| **Asymmetric Routing (ingress-only or egress-only)** | Missing `SYN-ACK` (infinite) or missing `SYN` | Missing `ACK` or missing `SYN-ACK` | **Unmeasurable!** Mark flow `one_way = true` |

`[OPINION]` (`HIGH`) **Critique fix for `about.md` Section 11:** Section 11 L440 only records `SYN -> SYN-ACK`. If a user runs NetChronos on their web server, every flow reports `~0.05 ms` RTT instead of the real client RTT! Recording both `Δ₁` (`syn_to_synack_us`) and `Δ₂` (`synack_to_ack_us`) and reporting `iRTT = Δ₁ + Δ₂` solves **client, server, and middlebox** placements uniformly with just 1 extra `u64` timestamp (`synack_ts`) during the handshake!

### Asymmetric Routing & SPAN/Tap Loss Effects
`[FACT]` (`HIGH`)
- **Asymmetric routing** (e.g., BGP/ECMP multi-homed ingress vs egress): Only one direction traverses the tap. Consequence: `packets[dir] > 0` while `packets[!dir] == 0`. `SpuriousRetransmit`, `DupAck`, `FastRetransmit`, `ACK`-based RTT, and `SYN-ACK/ACK` completion ratios **all fail** or falsely fire!
  - `[RECOMMENDATION]` Tag flows with `seen_dirs: u8` (`0b01`, `0b10`, `0b11`). Exclude unidirectional flows from handshake completion ratios and never flag `SpuriousRetransmit` or `FastRetransmit` when `!seen_both_dirs`.
- **SPAN port / Ring drops:** If the capture point drops packets `[1000..5000)`, the next packet `[5000..6448)` causes `seq > max_seq_end` (capture gap), and later `ACK = 6448` confirms the gap. Flagging `capture_gap_seen` on the flow lets the UI warn `"Capture drops detected on this flow — retransmit metrics may be understated"`.

---

## Section F — Hardware & Kernel Offload Artifacts (TSO, GSO, GRO, LRO, BIG TCP, Checksum)

`[FACT]` (`HIGH`) On Linux (`libpcap` / `AF_PACKET`), packet taps sit **between the kernel protocol stack and the physical NIC driver**:
- **Egress (TX):** Captured **before** NIC hardware segmentation (TSO) and hardware checksum insertion.
- **Ingress (RX):** Captured **after** driver/kernel packet coalescing (GRO / LRO).

### F.1 Super-Packets (TSO / GSO / GRO / LRO / BIG TCP)
| Artifact | Typical Size Observed | IPv4 `tot_len` Field | How Naive Parsers/Analyzers Break |
|---|---|---|---|
| **Classic TSO / GSO (TX)** | `1515 B – 65,535 B` | Valid `u16` (`≤ 65535`) | `snaplen = 128` + `min(ip_tot_len, caplen)` truncates `payload_len` to `~74B`; skews packet-count retransmit ratios (1 TX packet = 45 wire segments). |
| **GRO / LRO (RX)** | `1515 B – 65,535 B` | Valid `u16` (`≤ 65535`) | Coalesces multiple ACKs/segments into one packet; hides individual inter-packet arrival deltas (`< 3 ms` OOO resolution lost); inflates `wire_len`. |
| **Linux IPv4 BIG TCP (Linux ≥ 6.3)** | `65,536 B – 512 KiB+` | **`0` (Explicit kernel sentinel!)** | Parser checking `ip_tot_len >= ihl*4` drops all BIG TCP packets! Using `u16` for `payload_len` **overflows** (`mod 65536` or fails conversion)! |

**Interaction with Checksum Offload:** `[FACT]` (`HIGH`)
On TX with `tx-checksumming` enabled, the Linux kernel writes only the TCP pseudo-header checksum (or zero/garbage in the IPv4 header checksum) and marks `CHECKSUM_PARTIAL` in `sk_buff`. `libpcap` sees "invalid" TCP/IP checksums on nearly **100% of local outgoing packets**.
- `[RECOMMENDATION]` NetChronos v1 **MUST NOT** drop or mark `Malformed` on bad IP/TCP checksums (`about.md` Section 10 omits checksum validation—keep it omitted or track as an explicit non-error counter disabled for TX/super-packets).

### F.2 Safe `payload_len` Derivation Rule (Fixing Section 10 L374 & L393)
```rust
// Verified bounds vs wire-length separation:
// `data` has length `caplen <= slot.len_cap`. Never read beyond `data.len()`.
let l2_len = parsed_l2_offset; // 14 (Eth) or 18 (Eth + 802.1Q)
let ip_hdr_len = (ihl as usize) * 4;       // validated 20..=60 and within data
let tcp_hdr_len = (doff as usize) * 4;     // validated 20..=60 and within data

let tcp_payload_len: u32 = if ip_tot_len > 0 {
    // Standard IPv4 packet (incl. classic <=64KiB TSO/GRO and padded 60B Eth frames).
    let min_l3_l4 = ip_hdr_len + tcp_hdr_len;
    if (ip_tot_len as usize) < min_l3_l4 {
        return Err(ParseError::BadHeaderLen);
    }
    (ip_tot_len as u32) - (min_l3_l4 as u32)
} else {
    // ip_tot_len == 0: Linux IPv4 BIG TCP / pre-segmentation TSO skb.
    let total_hdrs = l2_len + ip_hdr_len + tcp_hdr_len;
    if (wire_len as usize) < total_hdrs {
        return Err(ParseError::BadHeaderLen);
    }
    // Note: if wire_len <= 1514 and ip_tot_len == 0, flag `warn_zero_totlen` (ambiguous malformed vs virtual TSO).
    wire_len - (total_hdrs as u32)
};
```
`[OPINION]` (`HIGH`) Look how clean this is:
- Zero possibility of out-of-bounds read (all header reads check `data.len() == caplen`, NOT `ip_tot_len` or `wire_len`).
- Ethernet 60-byte padded ACKs (`wire_len = 60, ip_tot_len = 40`) return `payload_len = 0` (correct!).
- Normal >128B packets captured with `snaplen = 128` return full `payload_len = 1448` (correct!).
- Classic 64 KiB TSO returns `payload_len = 65160` (correct!).
- Linux BIG TCP (`ip_tot_len == 0, wire_len = 196_662`) returns `payload_len = 196_608` cleanly in `u32` (correct!).

---

## Section G — Incident Detection Analysis (SYN Floods, RST Storms, Retransmission & Latency Spikes)

Refining `about.md` Section 14 (`nc-detect`) against header-only TCP failure modes:

| Incident | `about.md` Section 14 Draft Rule | Failure Mode in Real Traffic | Refined Header-Only Signal (`[RECOMMENDATION]`) |
|---|---|---|---|
| **SYN Flood** | `SYN > K` AND `SYN-ACK/ACK ratio < R` in 1 s window | 1) **Asymmetric routing** sees `SYN` without `SYN-ACK`/`ACK` (ratio = 0 → constant FP).<br>2) **SYN retransmissions** during normal outage look like high SYN count.<br>3) **SYN cookies** answer every SYN with stateless `SYN-ACK` (if attacker doesn't ACK, `SYN-ACK/ACK` ratio is still high, OR `SYN/SYN-ACK ≈ 1` while `ACK/SYN-ACK ≈ 0`). | Require `bi_dir_evidence` (at least some `SYN-ACK`s seen on tap, OR track `half_open_syns` with distinct `(src_ip, src_port)` count vs `syn_retx` count). Separate **Single-Flow SYN Retry Burst** from **Multi-Source/Multi-Port SYN Flood**. Use `(syns_new - handshakes_completed) > K` AND `completion_ratio < R` only when `syn_acks > 0` (else emit `"One-way SYN burst (possible flood or asymmetric path)"`). |
| **RST Storm** | `RST rate > baseline + n * sigma` | 1) **Port scan** against closed ports generates `RST+ACK` (`ack = syn.seq + 1`).<br>2) **Normal aggressive HTTP/DB pool teardown** sends `RST` instead of `FIN` (`SO_LINGER=0`).<br>3) **Middlebox/Firewall state timeout** resets idle flows. | Partition RSTs into: **Handshake-Rejection RST** (`RST` on `SYN_SENT` / closed port, `seq == 0 && RST+ACK`), **Established-Abrupt RST** (`RST` on established flow), and **Unsolicited/Out-of-Window RST**. Alert on Established-Abrupt or Handshake-Rejection surges separately in window summary! |
| **Retransmit Spike** | `retransmits / data_packets > threshold` | 1) **TSO asymmetry**: 1 TX super-packet (64 KB) + 1 wire retransmit (1.4 KB) = `1 / 2 = 50%` packet ratio despite `2.2%` byte loss!<br>2) Keepalives & OOO counted as retransmits in naive v1. | Compute **both** `true_retransmit_pkts / data_pkts` (excluding `KeepAlive` & `OutOfOrder`) AND **`retransmit_bytes / total_payload_bytes`**, requiring minimum volume (`data_bytes >= 64 KiB` or `data_pkts >= 50` in window) to avoid tiny-sample division spikes! |
| **Latency Spike** | `p99 RTT > m * rolling median` | 1) **Server-side captures** see `SYN->SYN-ACK ≈ 50µs`, masking WAN latency unless `SYN-ACK->ACK` is included.<br>2) **Delayed ACKs** add 40–200 ms spikes on low-rate flows.<br>3) Retransmissions without Karn's rule create fake 1000 ms RTTs. | Use `iRTT` (`Δ₁ + Δ₂`) + Karn-filtered data/TSval RTT samples; require minimum sample count (`n >= 10` in window) before firing EWMA/percentile spike. |

---

## Section H — Refined Minimal Retransmission & Flow Analysis Heuristic

`[RECOMMENDATION]` (`HIGH`) Keep NetChronos v1 **fast, O(1) memory per flow, zero heap allocation on the writer thread**, while fixing every Section A bug.

### H.1 Architecture Split: Transient Options vs. Stored `PacketMeta`
- **In `nc-parse` (writer thread, transient, zero-copy):** Parse Ethernet/IPv4/TCP into `PacketMeta` (stored in columnar blocks) **plus** a tiny `TcpParsedOpts` stack struct (`ts_val: Option<u32>`, `ts_ecr: Option<u32>`, `has_sack: bool`, `mss: Option<u16>`, `win: u16`, `l2_len: u8`, `warn_zero_totlen: bool`) passed straight to `nc-flow` without inflating on-disk columns!
- **In `PacketMeta`:** Change `payload_len: u16` → `payload_len: u32` (columnar `varint` still uses 1–2 bytes on disk for normal MTUs!).
- **In `nc-store` (`derived_flags: u8` bitmap):** Expand `about.md`'s 3-bit derived flags into a clean 1-byte bitmask:
  - bit 0: `FLAG_RETRANSMIT` (includes standard & fast retx; or split bit 0 `RETRANSMIT`, bit 1 `FAST_RETRANSMIT`)
  - bit 2: `FLAG_SPURIOUS_RETRANSMIT`
  - bit 3: `FLAG_OUT_OF_ORDER`
  - bit 4: `FLAG_DUP_ACK`
  - bit 5: `FLAG_KEEP_ALIVE`
  - bit 6: `FLAG_CAPTURE_GAP` (`seq > max_seq_end` or `ack > peer.max_seq_end`)
  - bit 7: `FLAG_SYN_OR_RST` (or keep `is_syn`/`is_rst` queryable directly via `tcp_flags` column!)

### H.2 Refined `Flow` State (`O(1)` Size, ~128 Bytes/Flow)
```rust
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpPacketClass {
    Normal,
    KeepAlive,
    KeepAliveAck,
    ZeroWindowProbe,
    DupAck,
    FastRetransmit,
    SpuriousRetransmit,
    OutOfOrder,
    Retransmit,
}

#[derive(Copy, Clone, Default)]
pub struct DirState {
    pub initialized: bool,
    pub max_seq_end: u32,        // highest seq + seg_len (SYN/FIN included!)
    pub max_seq_ts_us: u64,      // arrival time of packet that set max_seq_end
    pub last_ack: u32,           // highest/latest ACK field seen from this dir
    pub last_ack_ts_us: u64,
    pub last_win: u16,           // raw TCP window field (scaled/unscaled compare OK for dupack)
    pub ack_initialized: bool,
    pub dup_ack_count: u8,       // saturating counter
    pub last_was_keepalive: bool,
    // Single-slot RTT tracker (Karn-safe)
    pub rtt_probe_seq_end: Option<u32>,
    pub rtt_probe_ts_us: u64,
    pub rtt_probe_tainted: bool, // true if any retx touched unacked range
    // Optional RFC 7323 Timestamp RTT tracker
    pub last_tsval: Option<u32>,
    pub last_tsval_ts_us: u64,
}

pub struct Flow {
    pub first_ts_us: u64,
    pub last_ts_us: u64,
    pub dirs: [DirState; 2],
    pub packets: [u32; 2],
    pub bytes: [u64; 2],
    pub retx_packets: [u32; 2],
    pub retx_bytes: [u64; 2],
    pub ooo_packets: [u32; 2],
    pub dup_acks: [u32; 2],
    pub rsts: u16,
    pub flags_seen: u8,          // bitmask: seen_dir0, seen_dir1, capture_gap, handshake_retx
    // Handshake RTT breakdown
    pub syn_ts_us: Option<u64>,
    pub syn_seq: u32,
    pub synack_ts_us: Option<u64>,
    pub irtt_us: Option<u32>,    // delta1 + delta2
    pub syn_to_synack_us: Option<u32>,
    pub synack_to_ack_us: Option<u32>,
    // RFC 6298 estimator (microseconds, fixed-point or f32)
    pub srtt_us: Option<f32>,
    pub rttvar_us: f32,
}
```

### H.3 Step-by-Step Classification Algorithm (Per Packet)
Given normalized `(flow, dir)` where `rev = 1 - dir`, `seg_len = payload_len + syn_bit + fin_bit`, `seq_end = seq.wrapping_add(seg_len)`:

1. **5-Tuple Port Reuse / Fresh Connection Reset:**
   - If `is_syn && !is_ack` and `flow.dirs[dir].initialized`:
     - Check if `seq == flow.dirs[dir].max_seq_end.wrapping_sub(1)` (a **SYN retransmission**!) vs `seq != ...` (a **new connection reusing the 5-tuple** after `FIN`/`RST`/idle!).
     - If `seq` differs AND (`flow.rsts > 0` or `saw_fin` or `ts_us - flow.last_ts_us > 1_000_000`): reset `flow` state cleanly for the new connection incarnation (or rotate flow epoch) rather than comparing the new ISN against old `max_seq_end`!
     - If `seq` matches `syn_seq` (SYN retransmission): mark `handshake_retx = true` (Karn's rule: do **not** compute `irtt_us` from a retransmitted SYN!), classify as `Retransmit`, and return.
2. **Handshake RTT Tracking (`SYN`, `SYN-ACK`, `ACK`):**
   - Pure `SYN`: record `syn_ts_us = Some(ts_us)`, `syn_seq = seq` (if not already set; if already set & `seq == syn_seq`, mark tainted).
   - `SYN-ACK`: if `ack == syn_seq.wrapping_add(1)` and `!handshake_retx`: `syn_to_synack_us = Some(ts_us - syn_ts_us)`, `synack_ts_us = Some(ts_us)`.
   - First handshake `ACK` (`!SYN && is_ack && payload_len == 0` when `synack_ts_us.is_some() && irtt_us.is_none()`): `synack_to_ack_us = Some(ts_us - synack_ts_us)`, `irtt_us = delta1 + delta2`, seed RFC 6298 `srtt_us = Some(irtt_us as f32)`, `rttvar_us = irtt_us as f32 / 2.0`.
3. **Pre-Retransmission Probes (`KeepAlive`, `ZeroWindowProbe`):**
   - If `!(SYN || FIN || RST)` and `dirs[dir].initialized`:
     - **Keep-Alive:** `(payload_len <= 1) && seq == dirs[dir].max_seq_end.wrapping_sub(1)` → set `dirs[dir].last_was_keepalive = true`, classify `KeepAlive`, **do not** modify `max_seq_end` or `retx_packets`.
     - **Zero-Window Probe:** `payload_len == 1 && seq == dirs[dir].max_seq_end && dirs[rev].ack_initialized && dirs[rev].last_win == 0` → classify `ZeroWindowProbe`, update `max_seq_end` (or hold until ACKed; note probe byte advances `SND.NXT` only if accepted by receiver, wait—in RFC 9293 a rejected probe keeps `RCV.NXT`, an accepted probe advances it. Safer: advance `max_seq_end` only if `seq_gt(seq_end, max_seq_end)` and don't flag retx if repeated while `last_win == 0`!).
4. **Backward Sequence Check (`dirs[dir].initialized && seg_len > 0 && seq_lt(seq, dirs[dir].max_seq_end)`):**
   - First verify **2 GiB / Window Desync Guard (Section C.2):** if `dirs[dir].max_seq_end.wrapping_sub(seq) > 0x4000_0000` (over 1 GiB behind—impossible for any real TCP window), treat as capture-gap desync: reset `max_seq_end = seq_end`, flag `capture_gap`, classify `Normal`.
   - Else mark `dirs[dir].rtt_probe_tainted = true` (Karn's rule).
   - **4a. Spurious Retransmit:** If `!(SYN || FIN)` and `payload_len > 0` and `dirs[rev].ack_initialized` and `seq_le(seq_end, dirs[rev].last_ack)` → `SpuriousRetransmit`.
   - **4b. Fast Retransmit:** Else if `dirs[rev].ack_initialized && dirs[rev].dup_ack_count >= 2 && seq == dirs[rev].last_ack && (ts_us.saturating_sub(dirs[rev].last_ack_ts_us) < 20_000)` → `FastRetransmit`.
   - **4c. Out-of-Order:** Else if `seq != dirs[dir].max_seq_end`:
     - Let `ooo_thresh_us = flow.irtt_us.map(|r| r.clamp(200, 50_000)).unwrap_or(3_000) as u64`.
     - Wait: check **Wireshark quirk**: if `irtt_us` is 50 µs on loopback/10GbE, clamping `ooo_thresh_us` to at least `200 µs` (or using `max(irtt_us, 500 µs)`? No: if RTT is 100 µs, an RTO is >= 200 ms, while an OOO arrival is within ~RTT, so `irtt_us` itself without clamping too high avoids false OOO on fast LAN TLP!). Wait: if `irtt_us = 100 µs`, TLP fires at `2 * 100 µs = 200 µs`! So **do NOT floor `ooo_thresh_us` above `irtt_us`** when `irtt_us` is measured! Use `flow.irtt_us.unwrap_or(3_000).min(50_000) as u64`.
     - If `ts_us.saturating_sub(dirs[dir].max_seq_ts_us) < ooo_thresh_us` → `OutOfOrder`.
     - Else → `Retransmit`.
   - **4d. Exact Repeat (`seq == ...` handled above because `seg_len > 0` implies `seq < seq_end <= max_seq_end`)** → `Retransmit`.
   - *Note:* If `seq_gt(seq_end, dirs[dir].max_seq_end)` (partial overlap retransmit extending past `max_seq_end`, e.g., coalesced TSO/resegmentation!), update `max_seq_end = seq_end` and `max_seq_ts_us = ts_us`.
5. **Forward Progression (`!initialized || seq_gt(seq_end, dirs[dir].max_seq_end)`):**
   - If `dirs[dir].initialized && seq_gt(seq, dirs[dir].max_seq_end)` → sequence gap (`capture_gap` or OOO head packet!). Set `capture_gap` candidate; update `max_seq_end = seq_end`, `max_seq_ts_us = ts_us`, `last_was_keepalive = false`.
   - If `!dirs[dir].initialized`: set `initialized = true`, `max_seq_end = seq_end`, `max_seq_ts_us = ts_us`.
   - Arm single-slot RTT probe if `payload_len > 0 && dirs[dir].rtt_probe_seq_end.is_none()`: store `Some(seq_end)`, `ts_us`, `tainted = false`.
6. **Reverse-Side ACK Processing (`is_ack && !(SYN || FIN || RST)`):**
   - **6a. Data-to-ACK RTT Update (Karn-Filtered):**
     - If `dirs[rev].rtt_probe_seq_end` is `Some(probe_end)` and `seq_le(probe_end, ack)`:
       - If `!dirs[rev].rtt_probe_tainted` (no retransmit occurred while probe was in flight!) and `ts_us >= dirs[rev].rtt_probe_ts_us`:
         - Feed `sample = (ts_us - dirs[rev].rtt_probe_ts_us) as f32` into RFC 6298 (`SRTT`/`RTTVAR`). *(Optional refinement: also compare/log TSval-matched RTT separately so delayed-ACK bias can be seen.)*
       - Clear `dirs[rev].rtt_probe_seq_end = None`.
   - **6b. Pure ACK Classification (`seg_len == 0`):**
     - If `dirs[dir].ack_initialized && ack == dirs[dir].last_ack`:
       - If `dirs[rev].last_was_keepalive && win == dirs[dir].last_win`: classify `KeepAliveAck`, `dirs[rev].last_was_keepalive = false`.
       - Else if `win == dirs[dir].last_win || opts.has_sack`: increment `dup_ack_count = dup_ack_count.saturating_add(1)`, `last_ack_ts_us = ts_us`, classify `DupAck`.
       - Else (`win != last_win` and `!has_sack`): Window Update (`Normal`), `dup_ack_count = 0`, `last_win = win`.
     - Else (`!ack_initialized` or `seq_gt(ack, last_ack)`):
       - Reset `dup_ack_count = 0`, update `last_ack = ack`, `last_ack_ts_us = ts_us`, `last_win = win`, `ack_initialized = true`.
       - If `dirs[rev].initialized && seq_gt(ack, dirs[rev].max_seq_end)`: mark `FLAG_CAPTURE_GAP` (peer ACKed unseen data).

---

## Section I — Exact False-Positive (FP) and False-Negative (FN) Catalog

`[FACT]` / `[OPINION]` (`HIGH`) Every header-only analyzer without endpoint kernel visibility has irreducible FPs and FNs. Documenting these explicitly satisfies `about.md` Rule 9 (*"Honest limitations make you look more senior, not less"*).

### False Positives (Benign Traffic Marked as Anomalous)
1. **Delayed Reordering Exceeding `ooo_thres` (`FP -> Retransmit`):** If a multi-path/ECMP packet is delayed by `> 3 ms` (without handshake `iRTT`) or `> iRTT` (e.g., transient buffer jitter on one path), it arrives after `ooo_thres` and is misclassified as `Retransmit` rather than `OutOfOrder`.
2. **TSO / Wire-Level Retransmit Coalesced with GRO (`FP -> Spurious` or distorted counts):** On an RX host with GRO enabled, a delayed + retransmitted segment arriving before GRO flush can coalesce or arrive after the peer already ACKed on a parallel path.
3. **1-Byte Keepalive Preceding Unseen Packet (`FP -> Retransmit`):** If the capture ring dropped packet $N$ (`max_seq_end` didn't advance), a subsequent keepalive at `SND.NXT - 1` sits far behind or ahead of our stale `max_seq_end` and won't match `max_seq_end - 1`.
4. **Spurious Retransmission Appearance on Slow-Tap / Capture Reordering (`FP -> SpuriousRetransmit`):** If capture point sits close to the receiver, the sender's legitimate RTO retransmission crosses the network *after* the receiver's ACK already passed the tap (even though the ACK hadn't reached the sender yet!). Wireshark itself marks this `Spurious Retransmission` (known tap-perspective bias!).
5. **5-Tuple Reuse Without Inter-Flow Gap (`FP -> Retransmit`):** Rapid short-lived connections reusing `(src_ip, src_port, dst_ip, dst_port)` without `FIN`/`RST` (or if `FIN` was dropped) reuse the old `Flow` entry if `SYN` isn't properly resetting state.
6. **Asymmetric Routing (`FP -> SYN Flood`):** Seeing ingress `SYN` without egress `SYN-ACK`/`ACK` makes completion ratio `0%`.

### False Negatives (Real Loss/Retransmits Missed)
1. **Tail Packet Loss Before Capture Point (`FN -> Missed Retransmit`):** If packet $N$ was dropped **before** reaching a mid-path or receiver-side capture tap (e.g., dropped upstream of the SPAN port!), `max_seq_end` never advanced past $N$. When the sender retransmits $N$, the tap sees $N$ for the *first* time — **impossible to detect locally as a retransmission** (only `OutOfOrder` / `DupAck` downstream hints at it, or `LostSegment` if later packets arrived first!).
2. **SACK Partial Re-Retransmissions / Overlapping Re-Segmentation (`FN -> Partial Retx`):** If packet `[1000..2000)` was sent, `[1000..1500)` was lost, and sender re-segments `[1000..2500)` (overlapping old + new bytes), `seq == 1000 < 2000` catches the retransmit, **unless** `[1000..2000)` wasn't seen first. Conversely, if only `[1500..2000)` was resent *after* a `FIN` or window shrink, `payload_len` tracking needs care.
3. **Capture Ring / Kernel Drops (`FN -> Missed Retransmits & DupACKs`):** If NetChronos's SPSC ring drops the retransmission or the DupACKs, `FastRetransmit` downgrades to `Retransmit` (missed DupACKs) or goes completely unseen.
4. **TLP Retransmits on Fast LANs (`FN -> Mislabeled as OutOfOrder`):** When `iRTT` is unknown (mid-stream capture) on a `0.2 ms` LAN, Linux TLP fires at `2 × SRTT ≈ 0.4–2 ms < 3 ms`. Both Wireshark and NetChronos label that genuine TLP retransmission as `OutOfOrder` instead of `Retransmit`!

---

## Section J — Scripted Packet-Sequence Test Plan (`nc-parse` + `nc-flow`)

`[RECOMMENDATION]` (`HIGH`) Implement these **8 deterministic unit tests** in `crates/nc-flow/tests/tcp_sequences.rs` (feed synthetic `PacketMeta + TcpParsedOpts`, assert exact `TcpPacketClass`, `max_seq_end`, `rtt`, and counters), plus **1 golden `tshark` parity integration test** using `scapy` / `tc netem`.

*(Notation: Flow `A -> B` = `dir 0`, `B -> A` = `dir 1`. All `seq`/`ack` shown as raw `u32`.)*

### Test 1: 3-Way Handshake + Data + Delayed ACK + Karn's Exclusion
- **Sequence:**
  1. `t=0`: `dir=0, SYN, seq=1000, ack=0, len=0` → `Normal`, `dir0.max_seq_end=1001`, `syn_ts=0`.
  2. `t=12_000`: `dir=1, SYN|ACK, seq=5000, ack=1001, len=0` → `Normal`, `dir1.max_seq_end=5001`, `syn_to_synack_us=12_000`.
  3. `t=13_000`: `dir=0, ACK, seq=1001, ack=5001, len=0` → `Normal`, `synack_to_ack_us=1_000`, **`irtt_us=13_000`**, `srtt_us=13_000.0`.
  4. `t=20_000`: `dir=0, PSH|ACK, seq=1001, ack=5001, len=100` → `Normal`, `dir0.max_seq_end=1101`, arms RTT probe `1101 @ t=20_000`.
  5. `t=60_000`: `dir=1, ACK, seq=5001, ack=1101, len=0` → `Normal`, unambiguous sample `40_000 µs` (shows delayed ACK effect), updates `srtt_us`.
  6. `t=100_000`: `dir=0, ACK, seq=1101, ack=5001, len=200` → arms RTT probe `1301 @ t=100_000`.
  7. `t=300_000`: `dir=0, ACK, seq=1101, ack=5001, len=200` → **`Retransmit`**, sets `rtt_probe_tainted = true`!
  8. `t=315_000`: `dir=1, ACK, seq=5001, ack=1301, len=0` → `Normal`, **Karn's rule MUST reject RTT update** (`srtt_us` unchanged from step 5!).

### Test 2: TCP Keepalive (0-Byte & 1-Byte Garbage Octet + Keepalive ACK)
- **Setup:** Established flow at `dir0.max_seq_end = 2001`, `dir1.last_ack = 2001, last_win = 65535`.
- **Sequence:**
  1. `t=10_000_000`: `dir=0, ACK, seq=2000, ack=5001, len=0` (Linux 0-byte keepalive, `seq = max_seq_end - 1`) → **`KeepAlive`**, `retx_packets[0] == 0`.
  2. `t=10_010_000`: `dir=1, ACK, seq=5001, ack=2001, len=0, win=65535` → **`KeepAliveAck`**, `dup_acks[1] == 0`!
  3. `t=20_000_000`: `dir=0, ACK, seq=2000, ack=5001, len=1` (RFC 1122/9293 1-byte garbage keepalive) → **`KeepAlive`** (MUST NOT trigger `Retransmit`!), `dir0.max_seq_end` stays `2001`, `retx_packets[0] == 0`.
  4. `t=20_010_000`: `dir=1, ACK, seq=5001, ack=2001, len=0, win=65535` → **`KeepAliveAck`**.

### Test 3: Out-of-Order (OOO) Delivery Without DupACKs
- **Setup:** Established flow with `irtt_us = Some(10_000)` (`10 ms`, fallback test also with `irtt_us = None` using `3_000 µs`).
- **Sequence:**
  1. `t=100_000`: `dir=0, ACK, seq=2000, len=1000` → `Normal`, `max_seq_end=3000`.
  2. `t=100_500`: `dir=0, ACK, seq=4000, len=1000` → `Normal` (with `FLAG_CAPTURE_GAP`), `max_seq_end=5000`, `max_seq_ts_us=100_500`.
  3. `t=101_500` (`delta = 1_000 µs < 3_000 µs` and `< 10_000 µs`): `dir=0, ACK, seq=3000, len=1000` → **`OutOfOrder`**, `ooo_packets[0] == 1`, `retx_packets[0] == 0`.
  4. *(Negative control)* Same step 3 at `t=250_000` (`delta = 149_500 µs >= ooo_thresh`) → **`Retransmit`**, `retx_packets[0] == 1`.

### Test 4: Duplicate ACKs (Pure, Window Update Disambiguation, and SACK)
- **Setup:** `dir0.max_seq_end = 5000`, `dir1.last_ack = 2000, last_win = 64240`.
- **Sequence:**
  1. `t=50_000`: `dir=1, ACK, seq=5001, ack=2000, len=0, win=64240, has_sack=false` → **`DupAck`** (`dup_ack_count = 1`).
  2. `t=51_000`: `dir=1, ACK, seq=5001, ack=2000, len=0, win=65535, has_sack=false` → **`Normal` (Window Update)** (`dup_ack_count` resets to `0`, `last_win = 65535`).
  3. `t=52_000`: `dir=1, ACK, seq=5001, ack=2000, len=0, win=64000, has_sack=true` (window changed WITH SACK option!) → **`DupAck`** (`dup_ack_count = 1`).
  4. `t=53_000`: `dir=1, ACK, seq=5001, ack=2000, len=0, win=64000, has_sack=true` → **`DupAck`** (`dup_ack_count = 2`).

### Test 5: Fast Retransmission
- **Setup:** Continuation of Test 4 steps 3–4 (`dir1.last_ack = 2000`, `dup_ack_count = 2`, `last_ack_ts_us = 53_000`).
- **Sequence:**
  1. `t=54_000` (`delta = 1_000 µs < 20_000 µs`): `dir=0, ACK, seq=2000, len=1000` → **`FastRetransmit`**, `retx_packets[0] == 1`, `retx_bytes[0] == 1000`.
  2. *(Timing negative control)* If arrival is `t=80_000` (`delta = 27_000 µs >= 20_000 µs`) → **`Retransmit`** (RTO/timeout retx, not Fast Retransmit).

### Test 6: Spurious Retransmission
- **Setup:** `dir0.max_seq_end = 4000`, `dir1.last_ack = 4000` (already acknowledged!).
- **Sequence:**
  1. `t=250_000`: `dir=0, ACK, seq=2000, len=1000` (`seq_end = 3000 <= 4000`) → **`SpuriousRetransmit`**!
  2. *(Boundary)* `seq=3000, len=1000` (`seq_end = 4000 <= 4000`) → **`SpuriousRetransmit`**!
  3. *(Overlap)* `seq=3500, len=1000` (`seq_end = 4500 > 4000`, extends past cumulative ACK!) → NOT spurious (`Retransmit` or `Normal` advancing `max_seq_end` to `4500`).

### Test 7: 32-Bit Sequence Wraparound & `2 GiB` Boundary + Mid-Stream ISN `>= 0x8000_0000`
- **Subtest 7a (Normal Wraparound):**
  1. `dir0` starts mid-stream with `seq = 0xFFFF_FE00, len = 512` → **MUST classify `Normal`** (NOT `Retransmit` against `0`!), `max_seq_end = 0x0000_0000`.
  2. `dir0` sends `seq = 0x0000_0000, len = 1000` → `Normal`, `max_seq_end = 1000`.
  3. `dir0` retransmits `seq = 0xFFFF_FE00, len = 512` at `t + 250_000` → `seq_lt(0xFFFF_FE00, 1000)` is `true` → **`Retransmit`**.
  4. `dir1` ACKs `ack = 0x0000_03E8 (1000)` → `Normal`, `last_ack = 1000`.
  5. `dir0` resends `seq = 0xFFFF_FF00, len = 256` (`seq_end = 0x0000_0000`, `seq_le(0, 1000) == true`) → **`SpuriousRetransmit`**.
- **Subtest 7b (`2 GiB` Boundary Safety):**
  - `seq_lt(0, 0x8000_0000)` == `false` AND `seq_lt(0x8000_0000, 0)` == `false`.
  - Packet arriving `> 1 GiB` behind `max_seq_end` triggers desync reset (`FLAG_CAPTURE_GAP`), NOT `Retransmit`.

### Test 8: TSO / Linux IPv4 BIG TCP (`tot_len == 0`) & 5-Tuple Port Reuse
- **Subtest 8a (`nc-parse` + `nc-flow` TSO):**
  1. Synthetic Ethernet+IPv4+TCP frame truncated to `caplen = 128`, `wire_len = 65_214`, `ip_tot_len = 65_200`, `ihl=5, doff=5` → `nc-parse` MUST emit `payload_len = 65_160` (NOT `74`!).
  2. Synthetic BIG TCP frame (`caplen = 128`, `wire_len = 196_662`, `ip_tot_len = 0`, `ihl=5, doff=5`) → `nc-parse` MUST emit `payload_len = 196_608` (no panic, no `u16` overflow, no `BadHeaderLen`!).
  3. Subsequent Ethernet-padded 60-byte ACK (`caplen = 60, wire_len = 60, ip_tot_len = 40, ihl=5, doff=5`) → `payload_len = 0` (NOT `6`!).
- **Subtest 8b (5-Tuple Port Reuse):**
  - Flow completes (`FIN`/`RST` seen, `dir0.max_seq_end = 0x1000_0000`), idle for `2 s`, then fresh `SYN` arrives with `seq = 0x9000_0000` → resets flow incarnation, classifies **`Normal`**, measures new `iRTT`!

### Golden Integration Test (Real Linux / `tc netem` + `tshark` Parity)
- Generate controlled pcaps on a Linux `veth` pair using `scapy` and `tc netem delay 20ms loss 10%` (plus `ethtool -K veth0 tso on` and `tso off` variants).
- Assert NetChronos counts (`Retransmit + FastRetransmit + SpuriousRetransmit`, `OutOfOrder`, `DupAck`, `KeepAlive`) against `tshark -r fixture.pcap -Y "tcp.analysis.retransmission"`, `tcp.analysis.out_of_order`, `tcp.analysis.duplicate_ack`, `tcp.analysis.keep_alive`. Document intentional deltas (e.g., `BIG TCP` or capture-gap edge handling).

---

## Section K — Impact on NetChronos Storage, Query, UI & Interview Story

`[RECOMMENDATION]` (`HIGH`)
1. **Storage (`nc-store`):** Widen `payload_len` column from `u16` to `u32` (varint encoding keeps wire cost identical at 1–2 bytes for `<16 KiB` packets while preventing BIG TCP overflow). Store the 8-bit `derived_flags` bitmap (`RETRANSMIT`, `FAST_RETRANSMIT`, `SPURIOUS`, `OOO`, `DUP_ACK`, `KEEP_ALIVE`, `CAPTURE_GAP`) in every packet row and block `flag_summary` so queries like `retransmit=true` or `ooo=true` skip clean blocks in O(1).
2. **Pre-Aggregation (`1 ms` buckets):** Track separate bucket counters for `retransmits`, `retransmit_bytes`, `ooo`, `dup_acks`, `syn`, `syn_ack`, `rst`, `fin`, `capture_gaps`, plus `irtt` / Karn-clean `rtt` histogram quantiles.
3. **Browser UI (`nc-server` / TypeScript):** Show `SYN -> SYN-ACK` vs `SYN-ACK -> ACK` breakdown in the flow inspector (immediately revealing capture-point bias!), display distinct colors for `Retransmit` vs `Out-of-Order` vs `Spurious` on the timeline, and display a subtle badge when `capture_gap` or `asymmetric_flow` warnings are active.
4. **Interview Payoff:** Being able to explain why `about.md`'s naive `u16` + `min(ip_tot_len, caplen)` + `wrapping_sub as i32 < 0` + `max_seq_end` fails on Linux BIG TCP, SYN/FIN `SEG.LEN`, 1-byte keepalives, and exact `2 GiB` gaps demonstrates deep systems-engineering maturity.

---

## Section 5.1 — Verification & Validation Matrix (Verify)

| Claim / Finding | Basis / Primary Source Verified | Confidence | Status |
|---|---|---|---|
| Wireshark `packet-tcp.c` defines `TCP_A_KEEP_ALIVE` (`0x0008`), `TCP_A_DUPLICATE_ACK` (`0x0010`), `TCP_A_OUT_OF_ORDER` (`0x0200`), `TCP_A_FAST_RETRANSMISSION` (`0x0400`), `TCP_A_SPURIOUS_RETRANSMISSION` (`0x4000`), `TCP_A_KEEP_ALIVE_ACK` (`0x0100`) | Verified via `search_web` against Wireshark `epan/dissectors/packet-tcp.c` & User's Guide 7.5 | `HIGH` | Verified |
| Wireshark checks Keep-Alive (`seglen <= 1`, `seq == nextseq - 1`, `!SYN\|FIN\|RST`), Fast Retx (`dupacknum >= 2`, `seq == rev->lastack`, `< 20 ms`), OOO (`iRTT` or `3 ms` fallback), Spurious (`LE_SEQ(seq+seglen, rev->lastack)`) | Verified via `search_web` on `packet-tcp.c` `tcp_analyze_sequence_number` & Wireshark docs | `HIGH` | Verified |
| RFC 1982 forbids comparing serial numbers separated by exact `2^(31)` (`0x8000_0000`); `wrapping_sub as i32 < 0` breaks antisymmetry at `0x8000_0000` | Verified against RFC 1982 & direct 32-bit arithmetic proof | `HIGH` | Verified |
| `SYN` & `FIN` each consume 1 sequence octet (`SEG.LEN`) | Verified against RFC 9293 Section 3.3.1 / 3.4 | `HIGH` | Verified |
| RFC 7323 Section 4.3 requires echoing `TSval` of earliest unacknowledged segment (`TS.Recent`) under delayed ACK; host `TSval` clocks differ across OSes (`100–1000 Hz`, legacy Windows `10 Hz`) | Verified against RFC 7323 Section 4.3 & OS clock literature | `HIGH` | Verified |
| RFC 6298 specifies $\alpha=1/8, \beta=1/4, K=4$, Karn's exclusion, 1 s floor; Linux uses `TCP_RTO_MIN = 200 ms` (`HZ/5`) and RACK-TLP (RFC 8985, `PTO ≈ 2 × SRTT`) | Verified against RFC 6298, RFC 8985, Linux kernel docs | `HIGH` | Verified |
| Linux IPv4 BIG TCP (kernel ≥ 6.3) sets `ip->tot_len = 0` for `>64 KiB` GSO/GRO super-packets; TX checksum offload leaves partial/uncalculated TX checksums in `AF_PACKET` | Verified via `search_web` against LWN / Linux kernel networking / Wireshark offload docs | `HIGH` | Verified |
| `about.md` Section 10 L374 (`min(ip_tot_len, caplen)`) & Section 11 (`payload_len: u16`, `max_seq_end` missing `SYN`/`FIN` and `initialized` flag) fail as audited | Directly observed in [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) L222, L374, L393, L420–448 | `HIGH` | Verified |

---

## Section 5.2 — Adversarial Red-Team Critique (Red-Team)

| Attack / Failure Vector Against Our Refined Design | Severity | Concrete Defense / Tradeoff |
|---|---|---|
| **Attack 1: Memory Explosion Under SYN Flood.** Expanding `Flow` from ~80B to ~128–160B doubles RAM usage when an attacker sends 5M spoofed `SYN`s (`5M × 160B = 800 MB`, triggering OOM or massive eviction churn). | **HIGH** | **Two-Tier / Half-Open Cap:** Cap flow table entries (e.g., `MAX_FLOWS = 262_144`, ~40 MB bounded!) and evict unestablished `SYN_ONLY` entries aggressively (e.g., 2–5 s idle timeout) *before* evicting established flows! Also shrink `DirState` by packing booleans into 1 `u8` bitmask and storing `srtt_us`/`rttvar_us` in `u32` (microseconds) rather than floats if needed (~104 bytes total!). |
| **Attack 2: Fixed `20 ms` Fast-Retx & `3 ms` OOO Thresholds Fail Across WAN vs Loopback.** On a 120 ms intercontinental path, an endpoint's DupACKs or SACK-driven fast retx might arrive slightly skewed by tap queuing; on a 50 µs localhost veth test, TLP fires at `~100–200 µs < 3 ms` and is misclassified as `OutOfOrder` if handshake wasn't captured. | **MEDIUM** | Use `iRTT` dynamically when handshake is captured (`ooo_thresh = irtt.min(50_000)`), and allow `ooo_thresh` and `fast_retx_window` to be configurable detector parameters (`FlowConfig`), documenting the mid-stream `3 ms` fallback clearly as a Wireshark-equivalent limitation. |
| **Attack 3: `TSval` Collision / Reset Behind Load Balancers or Privacy Scrubbing.** Some middleboxes/CDNs zero out or randomize `TSval`/`TSecr`, or reuse a constant `TSval` across packets, causing `t_echo - t_sent` to match stale emissions. | **MEDIUM** | Only match `(TSval, ts)` when `TSval` **strictly advances** (`seq_lt(prev_tsval, new_tsval)`) AND expire any pending `TSval` probe older than `2 s`. If `TSval == 0` or never changes across 3 packets, disable TSval RTT for that direction and fall back to handshake/Karn data-ACK RTT. |
| **Attack 4: Capture Ring Drops Poisoning `max_seq_end` & `last_ack`.** If the SPSC ring drops 50 packets during a microburst, the writer sees a jump (`seq > max_seq_end`) and later sees retransmits of the dropped packets or ACKs past `max_seq_end`. | **HIGH** | Wire `capture_drop_epoch` from the ring buffer into the writer! Whenever `ring_drops` increments (or `seq_gt(seq, max_seq_end)`), set `FLAG_CAPTURE_GAP` on affected flows so incident detectors and the UI annotate retransmit/RTT metrics in that window as `"Degraded (capture drop)"` instead of fabricating clean stats. |
| **Attack 5: `BIG TCP` Detection False Trigger on Truly Corrupt `ip_tot_len == 0` Frame.** What if a malformed fuzzed 60-byte packet has `ip_tot_len == 0`? | **LOW** | Only apply the `wire_len` BIG TCP fallback when `wire_len > 1514` (exceeds standard Ethernet MTU) or `wire_len > 65535`. If `ip_tot_len == 0 && wire_len <= 1514`, emit `ParseError::BadHeaderLen` (or flag `Malformed`) so fuzzers and corrupt frames are caught safely. |

---

## Section 5.3 — Architecture Decision Records (ADRs)

### ADR-D4-01: Separate Buffer Bounds (`caplen`) from Sequence Length (`ip_tot_len` / `wire_len`), Widen `payload_len` to `u32`
- **Context:** `about.md` Section 8 sets `snaplen = 128`, Section 10 L374 advises trusting `min(ip_tot_len, caplen)`, and `PacketMeta.payload_len` is `u16`. This corrupts `payload_len` on every packet >128B, fails on Ethernet 60B padding if `wire_len` is used naively, and crashes/overflows on Linux IPv4 BIG TCP (`ip_tot_len == 0`, `wire_len > 65535`).
- **Options Considered:**
  1. Keep `u16` and clamp/drop BIG TCP (`tot_len == 0`).
  2. Raise `snaplen` to `65535` (wastes SPSC ring cache/RAM by 512×!).
  3. Keep `snaplen = 128` (or `160` if worst-case IPv4+TCP options desired), check all reads against `caplen`, compute `payload_len: u32` from `ip_tot_len - hdrs` (or `wire_len - hdrs` when `ip_tot_len == 0 && wire_len > 1514`), ignoring checksum validation on TX.
- **Decision:** **Option 3.** Keep fixed small `snaplen` (`128`–`160`), widen `PacketMeta.payload_len` to `u32` (stored as `varint` on disk), and isolate `caplen` strictly to slice bounds checking.
- **Consequences:** Zero ring memory bloat, accurate sequence math at `snaplen = 128`, full BIG TCP & Ethernet-padding immunity. Reversibility: trivial (schema version bump in `nc-store`).

### ADR-D4-02: Adopt Wireshark Precedence Cascade + `SEG.LEN` (`SYN`/`FIN`) + RFC 1982 Strict Ordering in `O(1)` Per-Flow Memory
- **Context:** `about.md` Section 11's naive `payload_len > 0 && (seq.wrapping_sub(max) as i32) < 0` misclassifies 1-byte keepalives, out-of-order bursts, spurious retransmits, 50% of mid-stream flows (`max_seq_end = 0`), and exact `2 GiB` gaps, while ignoring `SYN`/`FIN` sequence consumption.
- **Options Considered:**
  1. Keep naive `max_seq_end` only and disclaim everything in README.
  2. Replicate Wireshark's full unbounded per-packet `tcp_acked` list in memory.
  3. Implement Wireshark's precedence cascade (`KeepAlive` → `ZeroWindowProbe` → `DupAck` → `Spurious` → `FastRetx` → `OOO` → `Retx`) using fixed `O(1)` `DirState` structs (`initialized: bool`, `SEG.LEN` with SYN/FIN, RFC 1982 `seq_lt`, `< 1 GiB` desync guard, 5-tuple `SYN` reset).
- **Decision:** **Option 3.**
- **Consequences:** Bounded ~104–128B per flow, zero hot-path heap allocation, drastic reduction in false-positive retransmit incidents, direct parity with `tshark` on standard fixtures. Limitation: without storing full SACK interval lists, multiple disjoint SACK holes cannot be individually verified as spurious. Reversibility: isolated entirely inside `crates/nc-flow`.

### ADR-D4-03: Split Handshake RTT (`Δ₁`, `Δ₂`, `iRTT`) and Apply Karn's Rule + Optional `TSval/TSecr` Wall-Clock Matching
- **Context:** `about.md` Section 11 measures only `SYN -> SYN-ACK` (`Δ₁`), which collapses to near-zero on server-side captures, and lacks the `Flow` fields to track data-to-ACK RTT with Karn's exclusion.
- **Options Considered:**
  1. `SYN -> SYN-ACK` only.
  2. Full per-packet RTT tracking table per flow.
  3. Record both `Δ₁` (`SYN -> SYN-ACK`) and `Δ₂` (`SYN-ACK -> ACK`), `iRTT = Δ₁ + Δ₂` (excluding retransmitted SYNs), plus a 1-slot Karn-tainted data-to-ACK probe and optional 1-slot strictly-advancing `TSval -> TSecr` wall-clock matcher per direction, fed into RFC 6298 `SRTT`/`RTTVAR`.
- **Decision:** **Option 3.**
- **Consequences:** Correct RTT regardless of client/server/middlebox placement, immune to SYN-retry and retransmission ambiguity, exposes capture-point asymmetry directly in the UI. Reversibility: local to `nc-flow`.

### ADR-D4-04: Byte-Weighted Retransmission Incidents & Asymmetric/SYN-Cookie-Aware Flood Detection
- **Context:** TSO super-packets make `retransmits / data_packets` exaggerate loss rates by 10–45×, and asymmetric routing turns `SYN-ACK/ACK` ratio into permanent false SYN floods.
- **Options Considered:**
  1. Keep `about.md` Section 14 packet-count ratios verbatim.
  2. Use byte-weighted retransmit ratio (`retx_bytes / total_payload_bytes`, excluding keepalives and OOO, with minimum window volume guard), guard SYN-flood ratio on bidirectional visibility (`syn_acks > 0`) plus distinct source/port count, and partition RST storms (closed-port vs established).
- **Decision:** **Option 2.**
- **Consequences:** Eliminates TSO ratio distortion and asymmetric-tap alert storms; makes incident logs defensible on real mixed traffic. Reversibility: local to `nc-detect`.
