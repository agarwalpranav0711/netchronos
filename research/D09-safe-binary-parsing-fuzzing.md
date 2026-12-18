# Domain 9 — Safe Binary Parsing & Fuzzing Research Report (`nc-parse`)

**Date:** `2026-12-14`  
**Project:** NetChronos ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md))  
**Target Crate:** `crates/nc-parse` & `fuzz/`  
**Builder Environment (Verified):** Rust `1.97.1` (`stable-x86_64-pc-windows-msvc`), WSL2 `Ubuntu-22.04` (`x86_64-unknown-linux-gnu`)  
**Epistemic Legend:** Statements throughout are explicitly tagged **`FACT`** (directly observed in `about.md`, Rust std/crate docs, or verified advisories), **`OPINION`** (engineering judgment), or **`RECOMMENDATION`** (prescriptive action), with source confidence **`HIGH`**, **`MEDIUM`**, or **`LOW`**.

---

## Section A — Scope, `about.md` Audit & Architectural Challenges

### A.1 Scope & Design Constraints
- **FACT [HIGH]**: Per [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L75-L90), NetChronos rejects wrapper crates for its core engines ("Build the hard parts yourself: ring buffer, parser, storage format, index") and prohibits heap allocation or blocking on the capture/writer hot path ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L205-L210)).
- **FACT [HIGH]**: Section 10 ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L350-L409)) specifies a v1 zero-copy `&[u8] -> Result<PacketMeta, ParseError>` parser covering Ethernet II (with 802.1Q VLAN `0x8100`), IPv4, TCP, UDP, and basic DNS (transaction ID, QR, RCODE, QDCOUNT, first QNAME with bounded compression pointers).
- **FACT [HIGH]**: Section 8 ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222)) fixes default capture `snaplen = 128` bytes inside fixed 192-byte ring slots ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L269)), while Section 11 ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L436-L440)) depends on `PacketMeta.payload_len` for TCP retransmission detection (`seq + payload_len`) and ACK-to-data RTT matching (`ack == seq + payload_len`).

### A.2 Challenges to `about.md` Sections 10 & 20
**OPINION [HIGH]:** Implementing Section 10 verbatim introduces seven concrete correctness, observability, and DoS bugs. Every issue below MUST be resolved before coding `nc-parse`.

| # | `about.md` Reference | Underspecified / Flawed Claim | Concrete Failure Mode if Built As Written | Required Design Fix |
|---|---|---|---|---|
| 1 | Sec 10 ([L360](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L360)) | *"handle 802.1Q VLAN tag: ethertype `0x8100`, skip 4 bytes"* | Literal "skip 4 bytes" skips past the inner EtherType at bytes `[2..4]` of the 4-byte tag (which follows the 2-byte TCI)! Also omits 802.1ad QinQ (`0x88A8`), stacked VLAN depth bounds, and IEEE 802.3 length frames (`ethertype <= 0x05DC`). | Parse the 4-byte VLAN tag as `(tci: u16, inner_ethertype: u16)` in a bounded loop (`MAX_VLAN_DEPTH = 2`) supporting `0x8100` and `0x88A8`. |
| 2 | Sec 10 ([L373-L374](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L373-L374)) & Sec 11 ([L436](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L436)) | *"Total-length field may disagree with captured length. Trust the minimum, never read out of bounds."* | With `snaplen = 128`, a normal 1500-byte TCP segment has `ip_total_len = 1500` and `cap_remaining = 114`. Using `min(1500, 114)` for `payload_len` yields `~74` instead of `1460`, breaking Section 11's `max_seq_end = seq + payload_len` and flagging normal flows as retransmissions! Conversely, `ip_total_len < ihl * 4` underflows `total_len - ihl_bytes`. | Separate **slice bounds** (`cap_limit = min(ip_total_len, remaining)` for safe header slicing & stripping L2 padding) from **wire L4 payload length** (`ip_total_len.checked_sub(ip_hdr_len)?.checked_sub(l4_hdr_len)?`), bounded against `wire_len - l2_len`. |
| 3 | Sec 10 ([L399](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L399)) & Sec 16 ([L618](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L618)) | `Result<PacketMeta, ParseError>` where `TooShort` and `Unsupported` share one error bucket | Conflates (a) **expected non-v1 traffic** (ARP `0x0806`, IPv6 `0x86DD`, ICMP `1`), (b) **benign snaplen truncation** (`caplen < wire_len` cutting off TCP/DNS), and (c) **corrupted packets** (`ihl < 5`, `ip_total_len < ihl*4`). Counting ARP/IPv6 or snaplen truncation in the UI Health Bar's `parse errors` makes every real network look broken. | Return `ParseOutcome`: `Parsed(ParsedPacket)` \| `Ignored(IgnoredProto)` \| `Truncated(TruncatedAt)` \| `Malformed(ParseError)`. Count all four independently. |
| 4 | Sec 10 ([L372](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L372), [L381-L395](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L381-L395)) | *"Mark others as fragments and do not parse transport"* + `PacketMeta` struct | `PacketMeta` has **no** fragment flag/offset, **no** `cap_len` / `truncated` flag, **no** `vlan_id`, **no** `ttl` (requested in table L361), and **no** DNS fields—yet Section 13 ([L542](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L542)) requires `dns_errors` in 1 ms buckets! Also field ordering (`proto: u8, tcp_flags: u8` before `seq: u32`) leaves internal padding holes. | Add `meta_flags` bitfield (`IS_FRAGMENT`, `MORE_FRAGS`, `TRUNCATED`, `HAS_VLAN`, `HAS_DNS`), `vlan_id`, `ttl`, `cap_len`, pack fields by descending alignment (`u64 -> u32 -> u16 -> u8`), and attach optional stack-only `DnsMeta` (`Copy`, 0 heap alloc). |
| 5 | Sec 8 ([L222](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222)) vs Sec 10 ([L364](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L364)) | `snaplen = 128` bytes vs max header sizes & DNS QNAME | Eth (14) + VLAN (4) + IPv4 max IHL=15 (60) + TCP max DOFF=15 (60) = **138 bytes** (> 128). Even without IP options, Eth(14)+IPv4(20)+UDP(8)+DNS(12) = 54B, leaving only **74 bytes** for QNAME + QTYPE/QCLASS (RFC 1035 allows 255-byte QNAMEs). | Document `snaplen = 128` limitation honestly or bump capture default to `snaplen = 256` (still small for 320B ring slots) when DNS QNAME capture matters; handle truncated DNS headers/names explicitly via `TruncatedAt::Dns`. |
| 6 | Sec 10 ([L375](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L375)) | *"DNS name compression pointers can loop. Limit the number of jumps."* | Jump-count limit alone allows an attacker to craft a backward pointer pointing *inside* an earlier label (`[20][...][10][9B][ptr->mid]`), executing `max_jumps * 63` wasted byte reads even when every pointer points backward (`target < ptr_pos`). Also omits DNS message-relative base offset rule and 255-byte name cap. | Anchor offsets to byte `0` of the DNS header; enforce `target < ptr_pos`, a stack `[u64; 8]` visited-offset bitset (`0..512`), `max_jumps <= 16`, and RFC 1035 `decoded_wire_len <= 255`. |
| 7 | Sec 10 ([L404](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L404)) & Sec 20 ([L790](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L790)) | *"Golden tests: compare your parser's output against `tshark -T fields` on real pcaps"* | By default, `tshark` enables IP defragmentation, TCP stream desegmentation, and **relative TCP sequence numbers** (`tcp.seq` starts at 0/1 instead of raw wire `u32`), causing immediate false mismatches against a stateless per-packet parser! | Run `tshark` with `-n -o ip.defragment:FALSE -o tcp.desegment_tcp_streams:FALSE -o tcp.relative_sequence_numbers:FALSE` and extract `tcp.seq_raw` / `tcp.ack_raw` / `vlan.etype` / `frame.cap_len`. |

---

## Section B — Zero-Copy Binary Parsing Approaches in Rust (2026)

### B.1 Verified 2026 Ecosystem Snapshot (`crates.io` / Rust `std`)
- **FACT [HIGH]**: Verified crate versions and standard library stabilizations as of `2026-12-14`:
  - `slice::split_first_chunk` / `slice::split_last_chunk`: stabilized in **Rust 1.77.0** (source: [Rust std PR/docs](https://github.com/rust-lang/rust)).
  - `slice::split_at_checked` / `slice::split_at_mut_checked`: stabilized in **Rust 1.80.0** (source: [Rust 1.80 release notes](https://github.com/rust-lang/rust)). Available natively on the builder's Rust `1.97.1`.
  - `zerocopy`: **`0.8.66`** ([crates.io/crates/zerocopy](https://crates.io/crates/zerocopy)).
  - `bytemuck`: **`1.25.2`** ([crates.io/crates/bytemuck](https://crates.io/crates/bytemuck)).
  - `winnow`: **`1.0.5`** ([crates.io/crates/winnow](https://crates.io/crates/winnow)).
  - `nom`: **`8.0.0`** ([crates.io/crates/nom](https://crates.io/crates/nom)).
  - `etherparse`: **`0.21.1`** ([crates.io/crates/etherparse](https://crates.io/crates/etherparse)).

### B.2 Comparative Evaluation Matrix

| Approach | Version (2026) | Zero-Copy / Zero-Alloc | Alignment & Endianness Safety | Variable-Len Headers (IP/TCP Opts, VLAN, DNS) | Dependencies / `unsafe` | Fit for `nc-parse` |
|---|---|---|---|---|---|---|
| **Hand-written slice cursor** (`split_at_checked`, `split_first_chunk`, `from_be_bytes`) | Rust `1.80+` (`std`) | Yes (pure `&[u8]` slicing) | Alignment = 1 (byte-array reads); explicit `from_be_bytes` | **Best:** imperative checks, bounded loops, custom truncation vs malformed logic | **0 deps**, `#![forbid(unsafe_code)]` | **Primary Choice** |
| **`zerocopy`** (`FromBytes`, `Unaligned`, `byteorder::network_endian`) | `0.8.66` | Yes (`ref_from_prefix`, `SplitAt` DSTs) | Enforces `Unaligned` trait; `U16`/`U32` handle big-endian `.get()` | Awkward for bitfields (`version/ihl`), optional VLAN stacks, and DNS pointers; mixed with manual cursor anyway | 1 dep (`zerocopy-derive` proc-macro) | Strong Runner-Up (for fixed headers only) |
| **`bytemuck`** (`Pod`, `Zeroable`) | `1.25.2` | Partial (`try_pod_read_unaligned` copies value) | **Trap:** `from_bytes` fails/errors on unaligned offsets (Ethernet header is 14B -> IPv4 at offset 14 is 2-aligned, NOT 4-aligned!); no built-in endianness types | Poor; requires `#[repr(C, packed)]` + `[u8; N]` fields + manual `from_be_bytes` | 1 dep | **Poor fit** for network wire headers |
| **`winnow`** | `1.0.5` | Yes (`&mut &[u8]` stream) | Safe (`binary::be_u16`, `take`); no `unsafe` needed by caller | Good imperative ergonomics + hex trace debugging, but modal error wrapping obscures `Truncated` vs `Malformed` counts | Combinator crate + dep tree | Moderate (adds abstraction over simple packet loops) |
| **`nom`** | `8.0.0` | Yes (`IResult<&[u8], O, E>`) | Safe (`be_u16`, `take`); no `unsafe` needed by caller | Threading `(&[u8], O)` functionally makes DNS pointer jumps & clamping noisier than `&mut &[u8]` | Combinator crate + macro/trait errors | Weak vs `winnow` 1.0 or cursor |
| **`etherparse`** (`SlicedPacket` / `LaxSlicedPacket`) | `0.21.1` | Yes (returns slice views) | Handled internally | Handles Eth/VLAN/IPv4/IPv6/TCP/UDP; **no DNS parser** | External parser crate | **Violates `about.md` Filter #1** for prod; **Ideal as Differential Fuzz Oracle** |

### B.3 Technical Analysis of Alternatives
- **FACT [HIGH] — Why `bytemuck` creates an alignment trap on Ethernet+IPv4:** Ethernet II headers are **14 bytes** (`6 + 6 + 2`). Even if the capture ring slot starts at an 8-byte aligned address, the IPv4 header starts at byte offset `14` (`14 % 4 == 2`), and with one 802.1Q VLAN tag (`+4 = 18`), it still has alignment 2. Attempting `bytemuck::from_bytes::<Ipv4Header>(slice)` with native `u32` fields fails alignment validation (and raw pointer casting to `&T` with `align > 1` is instant **Undefined Behavior** in Rust). Using `#[repr(C, packed)]` with `[u8; 4]` arrays and `try_pod_read_unaligned` removes UB, but sacrifices zero-copy borrowing and still forces manual `from_be_bytes` on every field ([bytemuck docs](https://docs.rs/bytemuck)).
- **FACT [HIGH] — `zerocopy 0.8.66` strengths and limits:** `zerocopy::byteorder::network_endian::{U16, U32}` have `align_of == 1` (`Unaligned`), wrap `[u8; 2]` / `[u8; 4]`, and convert via `.get()` ([docs.rs/zerocopy](https://docs.rs/zerocopy/0.8.66/zerocopy/)). `FromBytes::ref_from_prefix` safely borrows a header prefix without copying, and `#[derive(SplitAt)]` handles trailing `[u8]` DSTs. However, network headers pack sub-byte fields (`version: 4 + ihl: 4`, `flags: 3 + frag_offset: 13`, `data_offset: 4 + reserved: 3 + ns: 1`) where `zerocopy` still requires manual bit-masking, and DNS label decompression cannot be expressed as a struct overlay.
- **FACT [HIGH] — `winnow 1.0.5` vs `nom 8.0.0`:** `winnow` refactored `nom`'s functional `FnMut(I) -> IResult<I, O, E>` signature into `&mut I` (`ModalResult`), allowing direct `if`/`for` loops and hex-dump parse traces ([docs.rs/winnow](https://docs.rs/winnow)). `nom 8.0.0` modernized its traits and moved text extras to `nom-language`. Both are valid for general formats, yet for 5 fixed+TLV packet layers, a 120-line std-only cursor is faster to compile, simpler to audit in LLVM assembly, and gives NetChronos 100% control over `Truncated` vs `Malformed` diagnostics.
- **FACT [HIGH] — `etherparse 0.21.1` as reference & oracle:** `etherparse` exposes `SlicedPacket` (strict length validation) and `LaxSlicedPacket` (falls back to remaining slice length via `LenSource::Slice` and reports partial layers + `stop_err`, specifically designed for snaplen-truncated captures; [docs.rs/etherparse](https://docs.rs/etherparse)).
- **RECOMMENDATION [HIGH]:** Build `nc-parse` using a **dependency-free hand-written slice cursor** (`split_at_checked` + `split_first_chunk` + `from_be_bytes`) with `#![forbid(unsafe_code)]`, and add `etherparse 0.21.1` **only** under `fuzz/Cargo.toml` as a differential cross-check oracle.

---

## Section C — Bounds-Check Elision, LLVM Codegen & Panic Surface

### C.1 Why `slice[a..b]` Panics Are Unacceptable
- **FACT [HIGH]**: Safe Rust indexing (`slice[i]` or `slice[a..b]`) lowers to a comparison against `slice.len()`, a conditional branch to a cold panic block calling `core::panicking::panic_bounds_check` (or `panic_slice_index_len_fail`), and a trap (`ud2` on x86_64) ([Rust compiler / LLVM codegen](https://doc.rust-lang.org)).
- **OPINION [HIGH]**: In NetChronos's single-writer-thread pipeline ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L175-L182)), a single malformed packet on the wire triggering a panic unwinds or aborts the writer thread, turning a single rogue packet into a **total capture outage (DoS)**—identical in operational impact to a C segfault.

### C.2 How LLVM Elides Bounds Checks (and When It Fails)
- **FACT [HIGH]**: LLVM's `ScalarEvolution` and range-analysis passes eliminate bounds checks completely when the slice length is proven statically or dominates all subsequent accesses:
  1. **`split_first_chunk::<const N: usize>()` (Rust 1.77+):** Performs **one** check (`self.len() >= N` via `split_at_checked(N)` internally) and returns `(&[u8; N], &[u8])`. Once you hold `hdr: &[u8; 20]`, accessing `hdr[0]`, `hdr[9]`, `hdr[12..16]` compiles with **zero** further bounds checks because `N = 20` is part of the array's compile-time type!
  2. **Upfront `split_at_checked(mid)` (Rust 1.80+):** Splitting `let (head, tail) = buf.split_at_checked(need)?;` establishes `head.len() == need` cleanly without panicking.
  3. **Iterator / bounded-slice traversal:** Iterating `for &b in slice` eliminates per-byte bounds checks.
- **FACT [HIGH]**: Conversely, checking `if buf.len() < 20 { return ... }` and then writing `buf[i + 4]` inside variable-offset loops often **fails** elision when `i` involves packet-controlled arithmetic (`ihl * 4` or `label_len + 1`), leaving cold panic branches inside hot loops that **increase register pressure and inhibit LLVM SIMD auto-vectorization**.

### C.3 Integer Arithmetic & Overflow Safety
- **FACT [HIGH]**: In Rust `--release` profiles ([about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L708) sets `opt-level = 3` without `overflow-checks = true`), integer overflow/underflow **wraps silently** (`0u16.wrapping_sub(20) == 65516`) instead of panicking! That silent wraparound reproduces C's classic integer-underflow bugs (`ip_total_len - ihl_bytes` turning `10 - 20` into `65526`) unless checked arithmetic is enforced.
- **RECOMMENDATION [HIGH]:** Enforce these rules at the crate root of `crates/nc-parse/src/lib.rs`:
  ```rust
  #![forbid(unsafe_code)]
  #![deny(
      clippy::indexing_slicing,
      clippy::unwrap_used,
      clippy::expect_used,
      clippy::panic,
      clippy::arithmetic_side_effects
  )]
  ```
  *(Note: if `clippy::arithmetic_side_effects` flags trivial loop increments, either use `checked_add`/`checked_sub`/`saturating_add` everywhere—recommended in parsers—or allow only explicitly proven bounded counters locally.)*

---

## Section D — Real-World Dissector Vulnerabilities (Verified Wireshark & tcpdump CVEs)

**FACT [HIGH]:** The following CVEs were verified via NVD (`nvd.nist.gov`), Wireshark advisories (`wireshark.org`), and vendor/CVE advisories during this research (`2026-12-14`).

| Tool | CVE / Advisory | Year | Dissector / File | Root Cause (CWE) | Operational Impact | How `nc-parse` Prevents It |
|---|---|---|---|---|---|---|
| **Wireshark** | `CVE-2017-9345` (`wnpa-sec-2017-26`) | 2017 | DNS (`packet-dns.c`) | Unbounded DNS loop via crafted input (found by OSS-Fuzz) | Infinite loop / 100% CPU DoS | Visited-offset bitset + `ptr < pos` + `max_jumps` + `255B` cap |
| **Wireshark** | `CVE-2018-11356` (`wnpa-sec-2018-29`) | 2018 | DNS (`packet-dns.c`) | NULL pointer deref on empty name in SRV record | Crash / DoS | No null pointers; empty root label `0x00` explicitly handled |
| **Wireshark** | `CVE-2018-9258` (`wnpa-sec-2018-21`) | 2018 | TCP (`packet-tcp.c`) | Improper data source lifecycle preservation | Crash / DoS | Stateless slice borrowing `&'a [u8]` tied to slot lifetime |
| **Wireshark** | `CVE-2020-25862` (`wnpa-sec-2020-12`) | 2020 | TCP dissector | Crash handling invalid `0xFFFF` checksum | Crash / DoS | Explicit handling / no `0xFFFF` special-case panics |
| **Wireshark** | `CVE-2022-3190` | 2022 | F5 Ethernet Trailer | Offset failed to advance -> infinite loop | Infinite loop / DoS | Monotonic cursor (`split_at_checked` always shrinks slice) |
| **Wireshark** | `CVE-2023-0666` & `CVE-2023-0667` | 2023 | RTPS & MSMMS | Untrusted packet length used without validation | **Heap buffer overflow / possible RCE** | Memory safety + zero heap alloc + bounds-checked slicing |
| **Wireshark** | `CVE-2023-2879` | 2023 | GDSDB | Unreachable loop exit condition (CWE-835) | Infinite loop / DoS | Bounded iteration counts on VLAN tags & DNS labels |
| **Wireshark** | `CVE-2023-6175` | 2023 | NetScreen parser | File parser crash on crafted capture | Crash / DoS | Also fuzz pcap frame headers (`fuzz_pcap_record`) |
| **Wireshark** | `CVE-2024-4854` | 2024 | MONGO & ZigBee TLV | TLV loop unreachable exit condition (CWE-835) | Infinite loop / DoS | Reject `tlv_len == 0` / require strict cursor progress |
| **Wireshark** | `CVE-2025-13946` | 2025 | MEGACO dissector | Infinite loop (CWE-835) in 4.4.x–4.6.1 | Infinite loop / DoS | Strict loop bounds & non-zero advance invariant |
| **Wireshark** | `CVE-2026-6527` (`wnpa-sec-2026-34`) | 2026 | ASN.1 PER | Dissector crash in 4.4.x–4.6.4 | Crash / DoS | `#![deny(clippy::indexing_slicing, unwrap_used, panic)]` |
| **tcpdump** | `CVE-2016-7975` & `CVE-2016-7926` | 2016 | `print-tcp.c:tcp_print()`, `print-ether.c` | Buffer overflow / over-read on malformed options/headers | Crash / memory corruption | `split_first_chunk` + `data_offset >= 5` + slice clamp |
| **tcpdump** | `CVE-2017-12995` | 2017 | `print-domain.c:ns_print()` | Circular DNS compression pointer infinite loop | Infinite loop / 100% CPU DoS | Visited-offset bitset + strict backward pointer + max jumps |
| **tcpdump** | `CVE-2017-13022` & `CVE-2017-13037` | 2017 | `print-ip.c` (`ip_printroute`, `ip_printts`) | Buffer over-read parsing IPv4 options | OOB read / crash | Skip IPv4 options via `split_at_checked(ihl * 4 - 20)` |
| **tcpdump** | `CVE-2018-14461` | 2018 | `print-ldp.c:ldp_tlv_print()` | Buffer over-read (CWE-125) on TLV length | OOB read / crash | Validate `tlv_len <= remaining` before slicing |
| **tcpdump** | `CVE-2020-8037` | 2020 | PPP decapsulator *(MEDIUM: vendor advisories)* | Untrusted length drives excessive heap allocation (CWE-400) | Memory exhaustion / OOM DoS | **Zero heap allocation** in `nc-parse`; fixed stack structs only |
| **tcpdump** | `CVE-2024-2397` | 2024 | PPP printer (`git master`) | Buffer management bug -> infinite loop (CWE-835) | Infinite loop / DoS | Immutable `&[u8]` cursor shrinks monotonically |

### D.1 Crucial Lesson for Rust Developers
**OPINION [HIGH]:** Rust's borrow checker and bounds checks eliminate **only** C-style RCE/memory corruption (`CVE-2023-0666`, `CVE-2016-7975`, `CVE-2017-13022`). Three whole vulnerability classes survive natively in safe Rust unless explicitly engineered out:
1. **Panic-DoS** (`slice[a..b]`, `unwrap()`, debug-mode overflow) — equivalent to crash CVEs.
2. **Logic Infinite Loops** (`CVE-2017-9345`, `CVE-2017-12995`, `CVE-2024-4854`, `CVE-2025-13946`) — safe Rust happily loops forever at 100% CPU if a cursor or DNS pointer stops advancing.
3. **Untrusted-Length OOM** (`CVE-2020-8037`) — `vec![0u8; packet_len as usize]` aborts the process even in 100% safe Rust. Zero-allocation `Copy` output types erase this entire attack surface.

---

## Section E — `nc-parse` Architecture: Cursor API, Error Taxonomy & `PacketMeta`

### E.1 Zero-Copy `PacketCursor<'a>` Design
**RECOMMENDATION [HIGH]:** Implement `PacketCursor<'a>` around Rust `1.80+` checked primitives:

```rust
pub struct PacketCursor<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> PacketCursor<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    #[inline]
    pub fn take_array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, tail) = self.buf.split_first_chunk::<N>()?;
        self.buf = tail;
        self.offset += N;
        Some(head)
    }

    #[inline]
    pub fn take_slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        self.offset += n;
        Some(head)
    }

    /// Clamp remaining slice to at most `len` bytes (used to strip L2 Ethernet padding).
    #[inline]
    pub fn clamp_remaining(&mut self, len: usize) {
        if let Some((head, _)) = self.buf.split_at_checked(len) {
            self.buf = head;
        }
    }

    #[inline]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.buf
    }
}
```
Notice why `clamp_remaining` is vital: if `buf.len() >= len`, `split_at_checked(len)` succeeds and strips Ethernet trailing padding cleanly; if `buf.len() < len` (snaplen truncation), `split_at_checked(len)` returns `None` and leaves `self.buf` untouched without panicking.

### E.2 `ParseOutcome`, `ParseError` Taxonomy & `ParseCounters`
**RECOMMENDATION [HIGH]:** Replace `about.md`'s monolithic `Result<PacketMeta, ParseError>` with a 4-way outcome so the UI Health Bar distinguishes wire attacks/corruption from snaplen truncation and normal non-IPv4 traffic:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseOutcome {
    Parsed(ParsedPacket),
    Ignored(IgnoredProto),
    Truncated(TruncatedAt),
    Malformed(ParseError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IgnoredProto {
    Ieee8023LengthFrame = 0, // ethertype <= 0x05DC
    Arp = 1,                 // 0x0806
    Ipv6 = 2,                // 0x86DD
    OtherEtherType = 3,
    OtherIpv4Proto = 4,      // e.g. ICMP (1), IGMP (2), GRE (47)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TruncatedAt {
    LinkHeader = 0,          // cap_len < wire_len & cap_len < 14 (or VLAN tag cut)
    Ipv4Header = 1,          // cap_len < wire_len & cut before IHL bytes
    TcpHeader = 2,           // cap_len < wire_len & cut before DOFF bytes
    UdpHeader = 3,           // cap_len < wire_len & cut before 8 bytes
    DnsHeaderOrName = 4,     // cap_len < wire_len & cut before DNS header/QNAME end
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ParseError {
    WireTooShortLink = 0,        // wire_len < 14 (or cap_len == wire_len and too short)
    VlanDepthExceeded = 1,       // > 2 stacked 802.1Q / 802.1ad tags
    BadIpVersion = 2,            // version != 4 on 0x0800 frame
    BadIpHeaderLen = 3,          // ihl < 5 (< 20 bytes)
    IpTotalLenBelowHeader = 4,   // ip_total_len < ihl * 4
    IpTotalLenExceedsWire = 5,   // l2_bytes + ip_total_len > wire_len (impossible wire framing)
    BadTcpDataOffset = 6,        // tcp data_offset < 5 (< 20 bytes)
    TcpHeaderExceedsIpPayload = 7, // tcp_hdr_len > ip_wire_payload_len
    BadUdpLen = 8,               // udp_len < 8
    UdpLenExceedsIpPayload = 9,  // udp_len > ip_wire_payload_len
    DnsHeaderTooShort = 10,      // non-truncated UDP payload < 12 bytes on port 53
    DnsBadLabelType = 11,        // label prefix bits == 01 or 10 (reserved / unsupported EDNS0)
    DnsPointerOutOfBounds = 12,  // pointer offset >= dns_buf.len()
    DnsPointerForwardOrSelf = 13,// pointer offset >= current_ptr_pos
    DnsPointerLoop = 14,         // visited-offset hit or > MAX_DNS_JUMPS (16)
    DnsNameTooLong = 15,         // decoded wire name > 255 octets (RFC 1035)
    DnsTruncatedMalformed = 16,  // wire packet ended mid-label when cap_len == wire_len
}
```
`ParseCounters` uses flat `u64` arrays (`ignored: [u64; 5]`, `truncated: [u64; 5]`, `malformed: [u64; 17]`) plus `parsed_ok: u64` — **zero allocation, `O(1)` branchless increment, directly exportable via `GET /api/status`**.

### E.3 Revised Zero-Alloc `PacketMeta` & `DnsMeta`
**RECOMMENDATION [HIGH]:** Reorder `PacketMeta` by descending alignment and add the missing metadata required by Sections 10, 11, and 13:

```rust
pub mod meta_flags {
    pub const HAS_VLAN: u8    = 1 << 0;
    pub const IS_FRAGMENT: u8 = 1 << 1; // frag_offset > 0 || MF == 1
    pub const NON_FIRST_FRAG: u8 = 1 << 2; // frag_offset > 0 (no L4 header!)
    pub const CAP_TRUNCATED: u8 = 1 << 3;  // cap_len < wire_len
    pub const HAS_DNS: u8     = 1 << 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PacketMeta {
    pub ts_us: u64,        // offset 0
    pub wire_len: u32,     // offset 8
    pub src_ip: u32,       // offset 12
    pub dst_ip: u32,       // offset 16
    pub seq: u32,          // offset 20
    pub ack: u32,          // offset 24
    pub cap_len: u16,      // offset 28 (actual captured bytes passed to parser)
    pub payload_len: u16,  // offset 30 (WIRE L4 payload len for retx/RTT!)
    pub src_port: u16,     // offset 32
    pub dst_port: u16,     // offset 34
    pub vlan_id: u16,      // offset 36 (0..4095, innermost tag if stacked)
    pub frag_offset: u16,  // offset 38 (byte offset = raw_13bit * 8; max 65528)
    pub proto: u8,         // offset 40 (6=TCP, 17=UDP, etc.)
    pub tcp_flags: u8,     // offset 41 (FIN..CWR)
    pub ttl: u8,           // offset 42
    pub meta_flags: u8,    // offset 43
    pub _pad: [u8; 4],     // offset 44..48 (explicit pad -> 48B clean stride)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsMeta {
    pub id: u16,
    pub qr: bool,
    pub rcode: u8,         // low 4 bits of flags
    pub qdcount: u16,
    pub qtype: u16,        // 0 if truncated before QTYPE
    pub qclass: u16,       // 0 if truncated before QCLASS
    pub qname_len: u8,     // <= 255
    pub qname_truncated: bool,
    pub qname: [u8; 255],  // ASCII dot-separated lowercase/raw wire labels, 0 heap alloc
}
```
*(Compile-time assertion: `const _: () = assert!(size_of::<PacketMeta>() == 48);`)*

---

## Section F — Layer-by-Layer Parsing Invariants

### F.1 Entry Signature: Why `wire_len` Must Be Passed In
- **OPINION [HIGH]:** `about.md` Section 10 specifies `parse(&[u8])`, yet `PacketMeta` requires `ts_us` and `wire_len` from the pcap/slot header! Without `wire_len`, a parser cannot distinguish a **snaplen-truncated valid packet** (`buf.len() < wire_len`) from a **wire-truncated malformed packet** (`buf.len() == wire_len`, physically too short).
- **RECOMMENDATION [HIGH]:** Define `pub fn parse_packet(ts_us: u64, wire_len: u32, cap_buf: &[u8]) -> ParseOutcome`. Inside, compute `let is_cap_truncated = (cap_buf.len() as u64) < (wire_len as u64);` (note: if `cap_buf.len() > wire_len as usize`, reject/clamp via `cap_buf.split_at_checked(wire_len as usize)` or record malformed pcap framing). Helper `short_err(is_cap_truncated, trunc_variant, mal_variant)` handles every header-length boundary uniformly!

### F.2 Ethernet II & Bounded VLAN Parsing
1. Take 14-byte Ethernet header via `cursor.take_array::<14>()` -> `ethertype = u16::from_be_bytes([hdr[12], hdr[13]])`.
2. Loop at most `MAX_VLAN_DEPTH = 2` times while `ethertype == 0x8100 || ethertype == 0x88A8`:
   - Take 4-byte tag via `cursor.take_array::<4>()` -> `tci = u16::from_be_bytes([tag[0], tag[1]])`, `vlan_id = tci & 0x0FFF`, **`ethertype = u16::from_be_bytes([tag[2], tag[3]])`**.
3. If loop hits 2 tags and `ethertype` is still `0x8100`/`0x88A8`, return `Malformed(VlanDepthExceeded)`.
4. Dispatch `ethertype`: `0x0800` -> IPv4; `0x0806` -> `Ignored(Arp)`; `0x86DD` -> `Ignored(Ipv6)`; `<= 0x05DC` -> `Ignored(Ieee8023LengthFrame)`; else `Ignored(OtherEtherType)`.

### F.3 IPv4, Ethernet Padding, Truncation & Wire Payload Length
Let `l2_len = cursor.offset()` (14, 18, or 22) and `wire_after_l2 = (wire_len as usize).saturating_sub(l2_len)`.
1. Take fixed 20-byte IPv4 header via `cursor.take_array::<20>()`.
2. `version = b0 >> 4` (must be `4`), `ihl = b0 & 0x0F` (must be `>= 5`). `ip_hdr_len = (ihl as usize) * 4`.
3. `ip_total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize`.
4. **Critical validation order (prevents underflow & padding bugs):**
   - Check `ip_total_len >= ip_hdr_len` (else `Malformed(IpTotalLenBelowHeader)`).
   - Check `ip_total_len <= wire_after_l2` (else `Malformed(IpTotalLenExceedsWire)` — catches lying IP length fields!).
   - Skip IPv4 options: `opts_len = ip_hdr_len - 20`; `cursor.take_slice(opts_len)` (if `None`, return `Truncated(Ipv4Header)` or `Malformed(BadIpHeaderLen)`).
   - `ip_wire_payload_len = ip_total_len - ip_hdr_len`.
   - **Strip Ethernet trailing padding:** `cursor.clamp_remaining(ip_wire_payload_len)`. Now `cursor.remaining()` is **never larger than `ip_wire_payload_len`** (so 6 bytes of L2 zero-padding on a 40-byte TCP ACK can never corrupt UDP/DNS parsing!), and is smaller **only** if `snaplen` truncated the packet.
5. **Fragmentation:** `flags_frag = u16::from_be_bytes([ip[6], ip[7]])`; `mf = (flags_frag & 0x2000) != 0`; `frag_offset = (flags_frag & 0x1FFF) * 8`.
   - If `frag_offset > 0`: set `IS_FRAGMENT | NON_FIRST_FRAG`, set `payload_len = ip_wire_payload_len as u16`, return `Parsed` **without** parsing TCP/UDP!
   - If `mf` (`frag_offset == 0`): set `IS_FRAGMENT`, continue to L4 header parsing (first fragment holds TCP/UDP header).

### F.4 TCP & UDP Invariants
- **TCP (`proto == 6`):**
  1. Take 20 bytes via `cursor.take_array::<20>()` (`None` -> `Truncated(TcpHeader)` / `Malformed`).
  2. `data_offset = (tcp[12] >> 4) as usize` (must be `>= 5`, else `Malformed(BadTcpDataOffset)`). `tcp_hdr_len = data_offset * 4`.
  3. Check `tcp_hdr_len <= ip_wire_payload_len` (else `Malformed(TcpHeaderExceedsIpPayload)`).
  4. Skip TCP options: `cursor.take_slice(tcp_hdr_len - 20)` (`None` -> `Truncated(TcpHeader)`).
  5. Compute **wire** TCP payload length: `payload_len = (ip_wire_payload_len - tcp_hdr_len) as u16` — ensuring Section 11's `seq + payload_len` works accurately even when `snaplen = 128` truncated the TCP payload!
- **UDP (`proto == 17`):**
  1. Take 8 bytes via `cursor.take_array::<8>()`.
  2. `udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize`.
  3. Validate `udp_len >= 8` (`BadUdpLen`) and `udp_len <= ip_wire_payload_len` (`UdpLenExceedsIpPayload`).
  4. Clamp remaining slice to `udp_len - 8` (`cursor.clamp_remaining(udp_len - 8)`), set `payload_len = (udp_len - 8) as u16`.
  5. If `src_port == 53 || dst_port == 53` and `!is_fragment` (`frag_offset == 0 && !mf`), invoke DNS parser on `cursor.as_slice()` (with `dns_wire_len = udp_len - 8`).

---

## Section G — Safe Bounded DNS Wire-Format & Compression Pointer Parsing

### G.1 RFC 1035 Section 4.1.4 & The Mid-Label Amplification Counterexample
- **FACT [HIGH]**: Under RFC 1035 Section 4.1.4, a compression pointer is 2 octets whose top 2 bits are `11` (`0xC0`), with the low 14 bits encoding an offset from **byte 0 of the DNS message header** (NOT the Ethernet/IP frame!) referencing a **prior occurrence** of the same name ([RFC 1035 §4.1.4](https://www.ietf.org/rfc/rfc1035.txt)). Max label length is `63` octets (`0x00..=0x3F`); max total wire domain name length is `255` octets (RFC 1035 §2.3.4).
- **FACT [HIGH] — Why `target < ptr_offset` + `max_jumps` alone is still vulnerable to loops:**
  Consider a crafted DNS packet whose QNAME starts at offset `12`:
  - Byte `12`: `0x14` (label length `20`, spanning bytes `13..=32`)
  - Byte `22` (inside that label's raw bytes!): `0x0A` (`10`, valid ASCII/control byte!) followed by 9 bytes (`23..=31`)
  - Byte `32`: `0x00`? Wait — place byte `22` as `0x0A` (`10`) + 9 bytes (`23..=31`), then at byte `33` put `0xC0 0x16` (`ptr -> offset 22`)!
  Notice: **`22 < 33`**, so `target < ptr_offset` **passes**! A parser without visited-offset tracking reads `[12: len=20 -> jumps to 33 -> ptr->22 -> reads len=10 at 22 -> lands back at 33 -> ptr->22 -> ...]` and loops `max_jumps` times, amplifying 20 bytes into `max_jumps * 10` bytes of work!

### G.2 Zero-Allocation Cycle-Proof Algorithm (`parse_dns_basic`)
**RECOMMENDATION [HIGH]:** Pass `dns: &[u8]` (base index `0` = DNS Transaction ID) and `dns_wire_len: usize` to the DNS parser, enforcing **four simultaneous invariants**:
1. **Header & Truncation Check:** If `dns.len() < 12`, return `Truncated(DnsHeaderOrName)` if `is_cap_truncated` (or `dns.len() < dns_wire_len`), else `Malformed(DnsHeaderTooShort)`. Read `id`, `flags`, `qdcount`. If `qdcount == 0`, return `Parsed` with `DnsMeta { qname_len: 0, .. }`.
2. **Visited-Offset Stack Bitmap + Hop Cap:** Allocate `let mut visited = [0u64; 8];` (64 bytes on stack = 512 offset bits, zero heap alloc) and `let mut jumps = 0u8;` (`MAX_DNS_JUMPS = 16`). Every time a compression pointer is followed at `pos` to `target`:
   - Require `target < pos` (rejects forward and self-pointers with `DnsPointerForwardOrSelf`).
   - Require `target < dns.len()` (else `Truncated` if `target < dns_wire_len`, else `DnsPointerOutOfBounds`).
   - If `target < 512`, check/set bit `(visited[target >> 6] >> (target & 63)) & 1`. **If already set -> immediately return `Malformed(DnsPointerLoop)`.** (Also mark `pos` itself visited before jumping!)
   - Increment `jumps += 1`; if `jumps > 16`, return `Malformed(DnsPointerLoop)`.
3. **Label Dispatch & RFC 1035 `255`-Octet Cap:** Track `wire_name_octets: usize` (sum of `1 + label_len` across labels, capped at `255`):
   - `len == 0`: root terminator; add `1` to `wire_name_octets` (must be `<= 255`), stop QNAME loop!
   - `len & 0xC0 == 0x00` (`1..=63`): normal label. Check `pos + 1 + len <= dns.len()`, enforce `wire_name_octets + 1 + len <= 255`, append `.` (if non-empty) + lowercase/raw bytes to `DnsMeta.qname` (`[u8; 255]`), advance `pos += 1 + len`.
   - `len & 0xC0 == 0xC0`: compression pointer. Check `pos + 2 <= dns.len()`, decode `target = (((b0 & 0x3F) as usize) << 8) | (b1 as usize)`. If this is the **first** pointer encountered in QNAME, save `end_of_qname_in_question = pos + 2` so QTYPE/QCLASS are read right after this pointer once decompression finishes! Set `pos = target`.
   - `len & 0xC0 == 0x40 || 0x80`: reserved / EDNS0 extended label -> return `Malformed(DnsBadLabelType)`.
4. **QTYPE / QCLASS Read:** At `q_tail = end_of_qname_in_question.unwrap_or(pos)`, if `q_tail + 4 <= dns.len()`, parse `qtype` and `qclass`; if truncated by snaplen, keep `qtype = 0, qclass = 0, qname_truncated = true` without throwing `Malformed`.

---

## Section H — Fuzzing Architecture & Platform Workflow (Windows vs WSL2)

### H.1 Fuzzing Tools Comparison (Verified 2026 Versions)

| Tool | Version (2026) | Toolchain | Windows MSVC (`x86_64-pc-windows-msvc`) | WSL2 Ubuntu-22.04 (`x86_64-unknown-linux-gnu`) | Role in NetChronos |
|---|---|---|---|---|---|
| **`cargo-fuzz` + `libfuzzer-sys`** | `0.13.2` / `0.4.13` | `+nightly` | **Not recommended / unsupported** (LLVM compiler-rt sanitizer & DLL issues) | **Native, full support** (ASan, UBSan, `cargo cov`) | **Primary coverage-guided fuzzer** |
| **`honggfuzz`** | `0.5.63` | `stable` or `nightly` | Unsupported (POSIX-oriented) | **Full support** (needs `binutils-dev`, `libunwind-dev`, `liblzma-dev`) | Secondary / hardware-feedback fuzzer if desired |
| **`proptest`** | `1.12.0` | `stable` (`1.97.1`) | **Native, fast** (`cargo test`) | **Native, fast** (`cargo test`) | **CI & local property tests** (no-panic, differential, round-trip) |

### H.2 Sanitizers & Cross-OS Workflow
- **FACT [HIGH]**: Rust's `-Z sanitizer=address` (ASan), `-Z sanitizer=undefined` (UBSan), and `-Z sanitizer=memory` (MSan) require `+nightly` and target ELF/Mach-O platforms (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, etc.; [Rust Unstable Book](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html)). MSan additionally requires rebuilding `std` (`-Zbuild-std`) and instrumenting all C/C++ dependencies to avoid false positives.
- **RECOMMENDATION [HIGH]:** Split daily testing and fuzzing across the builder's dual setup:
  - **Windows (`stable-x86_64-pc-windows-msvc`):** Run `cargo test` (unit tests + `proptest` 10k-case suites) and `cargo clippy -D warnings`.
  - **WSL2 Ubuntu-22.04 (`+nightly`, `x86_64-unknown-linux-gnu`):** Run `cargo +nightly fuzz` targets, ASan/UBSan checks, and `cargo cov`.
  - **Critical WSL2 Performance Rule:** Do **not** put `target/` or fuzz artifacts on `/mnt/d/` (Windows DrvFs/9P adds severe metadata overhead per mutated file/build). Export `CARGO_TARGET_DIR=/tmp/netchronos-fuzz-target` (or `~/nc-fuzz-target` on ext4) inside WSL2 while keeping source & minimized seed corpus in `d:\WebDev PROJECTS\NETChronos\fuzz\`.

### H.3 Sanitizer Modes for `nc-parse`
1. **Default ASan (`cargo +nightly fuzz run <target>`):** Catches OOB/UAF in any FFI crate (e.g., if also fuzzing `pcap-file` or `libpcap` wrappers) and adds runtime checks with moderate overhead.
2. **UBSan (`--sanitizer undefined`):** Catches signed/shift UB in unsafe blocks or C FFI.
3. **High-Throughput Mode (`--sanitizer none`):** Because `nc-parse` is `#![forbid(unsafe_code)]`, running `--sanitizer none` maximizes execs/sec for deep logic/branch exploration (DNS compression loops, VLAN combinations), complemented by shorter ASan/UBSan sweeps.
4. **MSan (`--sanitizer memory -Zbuild-std`):** Skip for pure-Rust `nc-parse` (zero `unsafe`, zero uninit reads); reserve for C FFI layers if added later.

### H.4 Recommended Fuzz Targets (`fuzz/fuzz_targets/`)
1. **`fuzz_parse_packet.rs`**: Feeds arbitrary `(wire_len: u32, data: &[u8])` (first 4 bytes -> `wire_len`, rest -> `cap_buf`) via `arbitrary::Arbitrary` into `nc_parse::parse_packet(0, wire_len, cap_buf)`. Assert: never panics; if `Parsed(p)`, `p.meta.cap_len as usize <= cap_buf.len()`.
2. **`fuzz_parse_dns.rs`**: Directly targets `nc_parse::parse_dns_message(data, wire_len)` bypassing Eth/IP/UDP headers so 100% of mutations hit DNS compression pointers & labels!
3. **`fuzz_diff_etherparse.rs`**: Runs `nc_parse::parse_packet` alongside `etherparse::LaxSlicedPacket::from_ethernet(data)` (dev-only dep in `fuzz/Cargo.toml`). Whenever both parse IPv4+TCP/UDP cleanly (non-fragment), assert exact equality on `src_ip`, `dst_ip`, `proto`, `src_port`, `dst_port`, `seq`, `ack`, `tcp_flags`, and `vlan_id`! (Catches silent semantic bugs that don't panic!)
4. **`fuzz_pcap_frame.rs`**: Fuzzes the classic pcap global + per-packet record header reader (`incl_len`, `orig_len`, endianness magic `0xA1B2C3D4` / `0xD4C3B2A1`) feeding into `nc-parse`, preventing Wireshark `CVE-2023-6175`-style file parser crashes.

---

## Section I — Corpus Seeding, Dictionaries & Coverage-Guided Workflow

### I.1 Corpus Construction & Minimization
1. **Extract Real Seed Inputs:** Write a small offline Rust helper (`scripts/extract_fuzz_seeds.rs` or `nc-cli` subcommand) reading `testdata/*.pcap` (Wireshark sample captures + local tcpdump captures covering VLAN, IPv4 options, fragments, TCP options, DNS queries/responses with pointers) and writing raw packet bytes (plus 4-byte `wire_len` prefix for `fuzz_parse_packet`) into `fuzz/corpus/fuzz_parse_packet/`.
2. **Add Adversarial Hand-Crafted Seeds:** Include all 15 malformed test cases from Section K in `fuzz/corpus/` so libFuzzer mutates *away* from boundary conditions (`ihl = 4/5/15`, `0xC00C` pointers, `udp_len = 7/8`).
3. **Minimize Before Long Runs:**
   ```bash
   export CARGO_TARGET_DIR=/tmp/nc-fuzz-target
   cargo +nightly fuzz cmin fuzz_parse_packet
   cargo +nightly fuzz tmin fuzz_parse_packet fuzz/artifacts/fuzz_parse_packet/crash-* # on any crash
   ```

### I.2 Fuzzing Dictionary (`fuzz/netchronos.dict`)
**RECOMMENDATION [HIGH]:** Pass `-dict=fuzz/netchronos.dict` so libFuzzer immediately discovers protocol magic constants without burning millions of cycles guessing 2-byte EtherTypes or DNS pointer tags:
```ini
# Ethernet EtherTypes (big-endian)
eth_ipv4="\x08\x00"
eth_arp="\x08\x06"
eth_vlan="\x81\x00"
eth_qinq="\x88\xA8"
eth_ipv6="\x86\xDD"

# IPv4 version/IHL & protocols
ip_v4_ihl5="\x45"
ip_v4_ihl15="\x4F"
ip_v4_bad_ihl="\x40"
ip_mf_flag="\x20\x00"
proto_icmp="\x01"
proto_tcp="\x06"
proto_udp="\x11"

# TCP data offset & flags
tcp_doff5="\x50"
tcp_doff15="\xF0"
tcp_bad_doff="\x30"
port_dns="\x00\x35"

# DNS compression pointers & labels
dns_ptr_hdr="\xC0\x0C"
dns_ptr_zero="\xC0\x00"
dns_ptr_max="\xFF\xFF"
dns_ext_label="\x41"
dns_res_label="\x80"
dns_root="\x00"
```
Run in WSL2:
```bash
cargo +nightly fuzz run fuzz_parse_packet -- -dict=fuzz/netchronos.dict -max_len=512 -jobs=4 -workers=4
```

### I.3 Coverage-Guided Workflow (`cargo fuzz coverage` & `cargo cov`)
- **FACT [HIGH]**: `cargo fuzz coverage <target>` compiles with `-C instrument-coverage` and emits `.profdata` under `fuzz/coverage/<target>/coverage.profdata` using `llvm-tools-preview` ([Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz/coverage.html)).
- **Workflow (WSL2):**
  ```bash
  rustup component add --toolchain nightly llvm-tools-preview
  cargo install cargo-binutils
  cargo +nightly fuzz coverage fuzz_parse_packet
  cargo cov -- show /tmp/nc-fuzz-target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/fuzz_parse_packet \
      --instr-profile=fuzz/coverage/fuzz_parse_packet/coverage.profdata \
      --format=html --output-dir=fuzz/coverage/html \
      --ignore-filename-regex='/.cargo/|rustc'
  ```
- Inspect uncovered branches in `fuzz/coverage/html/index.html`. Any unreached `ParseError` variant indicates a missing dictionary token or seed packet.

---

## Section J — Golden-Test Differential Harness (`nc-parse` vs `tshark -T fields`)

### J.1 Exact `tshark` Reference Command
**FACT [HIGH]**: By default, `tshark` reassembles IP fragments, desegments TCP streams, and normalizes TCP sequence numbers to `0` (`relative_sequence_numbers:TRUE`). Failing to disable all three produces false mismatches against a stateless per-packet parser.
```bash
tshark -r "$PCAP" -n \
  -o ip.defragment:FALSE \
  -o tcp.desegment_tcp_streams:FALSE \
  -o tcp.relative_sequence_numbers:FALSE \
  -o tcp.check_checksum:FALSE \
  -o udp.check_checksum:FALSE \
  -T fields -E header=y -E separator=$'\t' -E occurrence=l \
  -e frame.number -e frame.time_epoch -e frame.len -e frame.cap_len \
  -e eth.type -e vlan.id -e vlan.etype \
  -e ip.src -e ip.dst -e ip.proto -e ip.ttl -e ip.hdr_len -e ip.len \
  -e ip.flags.mf -e ip.frag_offset \
  -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw -e tcp.hdr_len -e tcp.flags -e tcp.len \
  -e udp.srcport -e udp.dstport -e udp.length \
  -e dns.id -e dns.flags.response -e dns.flags.rcode -e dns.count.queries -e dns.qry.name
```
*(Note: `-E occurrence=l` yields the innermost `vlan.id` and `vlan.etype` for stacked tags; for `dns.qry.name` on rare `qdcount > 1` packets, either capture with `-E occurrence=f` in a second column or explicitly normalize to the first comma-delimited entry in the comparator.)*

### J.2 Exact Divergence Handling Rules
1. **Effective L3 EtherType:** If `vlan.etype` is non-empty, compare against `vlan.etype`; otherwise `eth.type`.
2. **Non-First IPv4 Fragments (`ip.frag_offset > 0`):** Assert `nc-parse` sets `NON_FIRST_FRAG` and skips L4 fields (`src_port == 0`, `dst_port == 0`), matching `tshark` when `ip.defragment:FALSE` leaves `tcp.*`/`udp.*` blank.
3. **Ethernet Trailing Padding:** `tshark` strips L2 padding using `ip.len`; `nc-parse` clamps via `ip_total_len`, so `tcp.len` matches `PacketMeta.payload_len` even on padded 60-byte Ethernet frames.
4. **Snaplen-Truncated Packets (`frame.cap_len < frame.len`):** `tshark` leaves `tcp.len` or `dns.*` blank if the TCP/DNS header itself was truncated; `nc-parse` returns `Truncated(TruncatedAt::*)` when headers are cut, and `Parsed` with wire `payload_len` when headers fit within `cap_len`.
5. **Malformed Packets:** `tshark` emits `_ws.malformed` expert info or partial empty fields. Golden parity tests assert 100% field-by-field parity on valid traffic pcaps and explicitly assert `Malformed`/`Truncated` classification parity on adversarial pcaps.

### J.3 Integration Harness Structure
**RECOMMENDATION [HIGH]:** Place golden `.tsv` snapshots generated from `testdata/*.pcap` in `testdata/golden/` (committed to git so `cargo test` passes everywhere, including Windows without `tshark`), and provide `scripts/regen_golden.sh` + an integration test in `crates/nc-parse/tests/golden_tshark.rs` that invokes `tshark` dynamically when `NC_VERIFY_TSHARK=1` is set in WSL2 CI.

---

## Section K — Mandatory 15-Case Malformed-Packet Byte-Level Test Matrix

Every test case below specifies exact byte-level inputs fed to `parse_packet(ts_us=1000, wire_len, cap_buf)`.

| # | Test Name | Exact Byte-Level Construction / Condition | Expected `ParseOutcome` | Real CVE / Failure Defended |
|---|---|---|---|---|
| **01** | `empty_and_runt_eth` | `cap_buf` len = `0` or `13`, `wire_len = 13` (also test `wire_len = 60, cap_len = 13`). | `wire_len=13`: `Malformed(WireTooShortLink)`; `wire_len=60`: `Truncated(LinkHeader)` | OOB read (`CVE-2016-7926`) / Panic-DoS |
| **02** | `ieee_8023_length_frame` | 14B Eth header with bytes `[12..14] = [0x00, 0x3C]` (`ethertype = 60 <= 0x05DC`), `wire_len = 74`. | `Ignored(Ieee8023LengthFrame)` (NOT error!) | False error inflation / LLC misparse |
| **03** | `vlan_triple_stacked_loop` | Eth `[12..14]=0x8100`, VLAN1 `[14..18]=[0x00,0x0A, 0x88,0xA8]`, VLAN2 `[18..22]=[0x00,0x14, 0x81,0x00]`, VLAN3 `[22..26]=[0x00,0x1E, 0x08,0x00]`. | `Malformed(VlanDepthExceeded)` | Unbounded tag loop / stack DoS (`CVE-2023-2879`) |
| **04** | `vlan_valid_and_truncated` | (a) Eth `0x8100`, tag `[0x00, 0x2A, 0x08, 0x00]` + valid IPv4/UDP; (b) Eth `0x8100` with `cap_len = 16`, `wire_len = 64`. | (a) `Parsed` (`vlan_id = 42`, `HAS_VLAN`); (b) `Truncated(LinkHeader)` | Challenges `about.md` L360 "skip 4 bytes" bug |
| **05** | `ipv4_bad_version_or_ihl_lt5` | Eth `0x0800`; byte `14 = 0x65` (`version = 6` under `0x0800`) OR byte `14 = 0x44` (`version = 4, ihl = 4` -> 16B < 20B). | `Malformed(BadIpVersion)` / `Malformed(BadIpHeaderLen)` | Header length corruption (`CVE-2017-13022`) |
| **06** | `ipv4_ihl15_with_options_and_trunc` | Eth `0x0800`; byte `14 = 0x4F` (`ihl = 15`, 60B IP hdr), `ip_total_len = 80`, `wire_len = 94`; test (a) `cap_len = 94` (+20B TCP) and (b) `cap_len = 50` (cut inside IP options). | (a) `Parsed` (40B IP opts skipped, TCP parsed); (b) `Truncated(Ipv4Header)` | IPv4 options OOB read (`CVE-2017-13022`, `CVE-2017-13037`) |
| **07** | `ipv4_total_len_underflow_and_overflow` | (a) `ihl = 5` (`20`), `ip[2..4] = [0x00, 0x0A]` (`total_len = 10 < 20`), `wire_len = 60`; (b) `ip[2..4] = [0xFF, 0xFF]` (`total_len = 65535`), `wire_len = 74`. | (a) `Malformed(IpTotalLenBelowHeader)`; (b) `Malformed(IpTotalLenExceedsWire)` | Integer underflow (`10 - 20 = 65526`) / `CVE-2023-0667` |
| **08** | `eth_padding_with_udp_and_tcp` | `cap_len = wire_len = 60` (min Eth frame); `ihl = 5`, `ip_total_len = 40` (20B IP + 20B TCP ACK), trailing bytes `[54..60] = [0xDE; 6]` L2 padding. | `Parsed` with `payload_len = 0` (padding stripped, NOT `payload_len = 6`!) | False TCP payload & retransmission corruption |
| **09** | `snaplen_truncated_tcp_data` | `wire_len = 1514`, `cap_len = 128`, Eth(14) + IPv4(`ihl=5, total_len=1500`) + TCP(`doff=5, seq=1000, ack=500, flags=ACK`), 74B of captured payload. | `Parsed` with `CAP_TRUNCATED` set AND **`payload_len = 1460`** (NOT `74`!) | Protects Sec 11 retx (`max_seq_end`) under `snaplen=128` |
| **10** | `ipv4_fragment_first_vs_nonfirst` | (a) `flags_frag = 0x2000` (`MF=1, frag_off=0`) + valid 8B UDP; (b) `flags_frag = 0x0001` (`MF=0, frag_off=8`) with garbage bytes after IPv4. | (a) `Parsed` (`IS_FRAGMENT`, `NON_FIRST_FRAG=0`, UDP parsed); (b) `Parsed` (`IS_FRAGMENT\|NON_FIRST_FRAG`, ports=0) | Misinterpreting fragment payload as TCP/UDP header |
| **11** | `tcp_bad_doff_and_exceeds_ip` | (a) `ip_total_len = 40`, TCP byte `12 = 0x40` (`doff = 4` -> 16B < 20B); (b) `ip_total_len = 40` (`ip_payload = 20B`), TCP byte `12 = 0xF0` (`doff = 15` -> 60B > 20B). | (a) `Malformed(BadTcpDataOffset)`; (b) `Malformed(TcpHeaderExceedsIpPayload)` | TCP option OOB (`CVE-2016-7975`) / underflow (`20 - 60`) |
| **12** | `udp_len_bad_and_exceeds_ip` | (a) UDP `[4..6] = [0x00, 0x07]` (`udp_len = 7 < 8`); (b) `ip_total_len = 40` (`ip_payload = 20`), UDP `[4..6] = [0x01, 0x00]` (`udp_len = 256 > 20`). | (a) `Malformed(BadUdpLen)`; (b) `Malformed(UdpLenExceedsIpPayload)` | UDP underflow (`7 - 8`) & OOB slice read |
| **13** | `dns_compression_self_and_mutual_loop` | UDP port `53`, `qdcount = 1`: (a) QNAME at DNS offset `12 = [0xC0, 0x0C]` (self-loop); (b) DNS offset `12 = [0xC0, 0x0E]`, offset `14 = [0xC0, 0x0C]` (mutual 2-node loop); (c) forward pointer `[0xC0, 0x10]` pointing past `12`. | (a) & (b) & (c): `Malformed(DnsPointerForwardOrSelf)` (forward caught immediately!) | DNS infinite loops (`CVE-2017-9345`, `CVE-2017-12995`) |
| **14** | `dns_mid_label_backward_loop_and_255_cap` | (a) DNS offset `12 = [0x14]` (len 20), offset `22 = [0x0A]` (len 10 inside label), offset `33 = [0xC0, 0x16]` (backward ptr to offset `22`!); (b) 5 labels of length `63` (`5 * 64 = 320 > 255`) chaining back cleanly. | (a) `Malformed(DnsPointerLoop)` on 2nd visit to `22`!; (b) `Malformed(DnsNameTooLong)` | Defeats naive backward-only check (`22 < 33` trap!) & memory DoS |
| **15** | `dns_bad_label_type_and_oob_ptr` | (a) QNAME starts with `0x41` (EDNS0/reserved `01` top bits) or `0x80` (`10` top bits); (b) QNAME `[0xC0, 0xFA]` pointing to offset `250 >= dns.len()` when `cap_len == wire_len == 70`. | (a) `Malformed(DnsBadLabelType)`; (b) `Malformed(DnsPointerOutOfBounds)` | Invalid label type confusion & OOB pointer read |

---

## Verify (5.1) — Verification Gate & Acceptance Criteria

Run these checks before marking `nc-parse` complete (unmeasured metrics marked `[TO MEASURE]`):

| Check | Environment | Command | Acceptance Gate |
|---|---|---|---|
| **Strict Lint & No-Unsafe** | Windows / WSL2 | `cargo clippy -p nc-parse --all-targets -- -D warnings` | `0` warnings; `#![forbid(unsafe_code)]` active |
| **Unit + 15 Adversarial Tests** | Windows / WSL2 | `cargo test -p nc-parse` | 100% pass across all 15 Section K byte-level tests + layer tests |
| **Property Tests (`proptest`)** | Windows (`1.97.1`) & WSL2 | `PROPTEST_CASES=50000 cargo test -p nc-parse prop_` | 50,000 random/mutated byte slices & differential invariants pass with `0` panics |
| **Golden Parity vs `tshark`** | WSL2 (`tshark` installed) | `NC_VERIFY_TSHARK=1 cargo test -p nc-parse golden` | 100% field parity on sample real pcaps (with `-o ip.defragment:FALSE` & `-o tcp.relative_sequence_numbers:FALSE`) |
| **Coverage-Guided Fuzzing** | WSL2 (`+nightly`) | `CARGO_TARGET_DIR=/tmp/nc-fuzz-target cargo +nightly fuzz run fuzz_parse_packet -- -dict=fuzz/netchronos.dict -max_total_time=14400` | **>= 4 hours** combined across targets (ASan + `--sanitizer none` + `fuzz_diff_etherparse`), `0` crashes/timeouts; `[TO MEASURE]` execs/sec |
| **Fuzz Corpus Coverage** | WSL2 (`+nightly`) | `cargo +nightly fuzz coverage fuzz_parse_packet` + `cargo cov` | `>= 95%` line coverage across `crates/nc-parse/src/` (`[TO MEASURE]`) |
| **Single-Core Benchmark** | WSL2 / Native (`--release`) | `cargo bench -p nc-parse` | Report median & IQR Mpps / ns-per-packet on fixed pcap (`[TO MEASURE]`) |

---

## Red-Team (5.2) — Adversarial Critique of Our Own `nc-parse` Design

1. **Attack Vector: DNS Pointer Relative Base Mismatch (`offset 0`)**  
   *Threat:* If a refactor passes the full Ethernet/UDP slice into the DNS parser instead of slicing `dns = cursor.as_slice()`, a pointer `0xC00C` points to byte `12` of the Ethernet header (inside MAC addresses!) instead of byte `12` of the DNS header, silently corrupting every compressed DNS name or causing `DnsPointerOutOfBounds`.  
   *Defense:* Add an explicit unit + golden test verifying `0xC00C` resolves DNS offset `12` inside an 802.1Q VLAN + IPv4 options packet (`l2+l3+udp = 18+60+8 = 86` bytes before DNS byte `0`).
2. **Attack Vector: `snaplen = 128` Truncates Long DNS Queries and IPv4+TCP Options**  
   *Threat:* `about.md` Section 8 sets `snaplen = 128`, yet `14 (Eth) + 4 (VLAN) + 60 (max IPv4) + 60 (max TCP) = 138 > 128`, and DNS QNAMEs can reach `255` bytes.  
   *Defense:* `nc-parse` accurately marks those as `Truncated(TruncatedAt::TcpHeader | DnsHeaderOrName)` rather than `Malformed`, AND `about.md` should consider bumping `snaplen` to `256` if DNS payload visibility matters.
3. **Attack Vector: `DnsMeta` Stack Copy Overhead on Non-DNS Packets**  
   *Threat:* Returning `(PacketMeta, Option<DnsMeta>)` by value on every packet moves a `~272`-byte struct across stack frames even when 99% of packets are TCP!  
   *Defense:* Keep `parse_packet` writing `PacketMeta` (`48B`) cleanly, and pass `&mut Option<DnsMeta>` (or parse DNS lazily only when `meta.has_dns_candidate()` / port `53`) so the TCP hot path never initializes or copies `255`-byte `[u8; 255]` arrays!
4. **Attack Vector: Spoofed `ip_total_len` vs Truncated Wire Capture**  
   *Threat:* What if a NIC offloads TSO/LRO (`Large Receive Offload`) in a pcap capture where `wire_len` or `ip_total_len == 0` (`TSO` sets `ip_total_len = 0` before NIC segmentation!)?  
   *Defense:* Real-world Linux loopback/TSO pcaps sometimes record `ip_total_len == 0` on outbound GSO/TSO frames! Check if `testdata` contains TSO frames (`ip_total_len == 0 && wire_len > l2_len + ip_hdr_len`); if so, document as `Malformed(IpTotalLenBelowHeader)` or explicitly track an `IpTsoZeroLen` counter so it doesn't distort benchmarks.
5. **Attack Vector: Forgetting the `pcap` / `pcap-file` Frame Reader**  
   *Threat:* Fuzzing only `nc-parse` leaves the pcap record parser (`incl_len`, `orig_len`) un-fuzzed (`CVE-2023-6175` was a file-format parser bug, not a protocol dissector!).  
   *Defense:* Fuzz Target #4 (`fuzz_pcap_frame`) specifically hammers pcap file/record framing before feeding `nc-parse`.
6. **Attack Vector: Differential Oracle Bias (`etherparse`)**  
   *Threat:* `etherparse::LaxSlicedPacket` and `nc-parse` could share the same misconception on an edge case (e.g., both reject `ip_total_len == 0`), and `etherparse` does not parse DNS at all.  
   *Defense:* Pair `etherparse` differential fuzzing with `tshark -T fields` golden testing (an independent C codebase) and explicit RFC 1035 unit vectors for DNS.

---

## ADRs (5.3) — Architecture Decision Records (Domain 9)

### ADR-D09-01: Hand-Written `split_at_checked` Cursor vs Combinator / Cast Crates
- **Context:** `nc-parse` parses 5 fixed/TLV wire protocols (Eth/VLAN, IPv4, TCP, UDP, DNS) on the hot path under strict zero-allocation and `about.md` self-authored engineering rules.
- **Decision:** Implement a dependency-free `PacketCursor<'a>` using Rust `1.80+` `split_at_checked`, Rust `1.77+` `split_first_chunk::<N>`, `from_be_bytes`, and `#![forbid(unsafe_code)]` + `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]`.
- **Rejected Alternatives:** `bytemuck 1.25.2` (alignment failures at 14B Ethernet boundary + no endian wrappers); `zerocopy 0.8.66` (helpful for fixed structs, awkward for sub-byte bitfields, VLAN stacking, and DNS loops); `winnow 1.0.5` / `nom 8.0.0` (extra dependency/compile overhead for simple cursor loops); `etherparse 0.21.1` (violates `about.md` Filter #1, lacks DNS).
- **Consequences:** 0 external runtime dependencies, maximal LLVM bounds-check elision via fixed arrays `[u8; N]`, full control over error/truncation classification. **Confidence: `HIGH`**.

### ADR-D09-02: Four-Way `ParseOutcome` & 48-Byte `PacketMeta` (Challenging `about.md` Sec 10)
- **Context:** `about.md` Section 10 returns `Result<PacketMeta, ParseError>`, mixing ARP/IPv6, snaplen truncation, and true wire corruption, and omits fragment, truncation, VLAN, TTL, and DNS metadata from `PacketMeta`.
- **Decision:** Return `ParseOutcome::{Parsed, Ignored, Truncated, Malformed}` with flat `[u64; N]` counters per variant, reorder `PacketMeta` to 48 bytes (`Copy`, zero padding holes) with `meta_flags`, `cap_len`, `vlan_id`, `frag_offset`, `ttl`, and pass an optional `&mut DnsMeta` out-parameter only for port 53 non-fragments.
- **Consequences:** UI Health Bar accurately separates real malformed packets from ARP/IPv6 noise and snaplen cutoffs; TCP hot path avoids copying 255B DNS buffers. **Confidence: `HIGH`**.

### ADR-D09-03: Separate Slice Clamping from Wire `payload_len`
- **Context:** `about.md` L374 suggests using `min(total_len, cap_len)`, which breaks TCP `seq + payload_len` retransmission math (Section 11) whenever `snaplen = 128` truncates a data segment.
- **Decision:** Validate `ip_total_len >= ihl*4` and `l2_len + ip_total_len <= wire_len`; compute `PacketMeta.payload_len` from **wire** `ip_total_len - ip_hdr_len - l4_hdr_len`, while clamping the `&[u8]` slice (`clamp_remaining`) to strip Ethernet trailing L2 padding.
- **Consequences:** Accurate retransmission & RTT tracking under `snaplen = 128`, immune to L2 padding leakage and integer underflow. **Confidence: `HIGH`**.

### ADR-D09-04: Bounded Zero-Alloc DNS Decompression (Visited Bitset + Strictly Prior + 255B Cap)
- **Context:** Limiting only jump counts (as suggested in `about.md` L375) leaves parsers vulnerable to backward mid-label amplification loops; RFC 1035 pointers are relative to DNS byte `0`.
- **Decision:** Anchor offsets to DNS byte `0`; enforce `target < pos`, `target < dns.len()`, stack `[u64; 8]` visited-offset bitmap (`0..512`), `MAX_DNS_JUMPS = 16`, and RFC 1035 `wire_name_len <= 255`.
- **Consequences:** Zero heap allocations, `O(1)` loop detection even on crafted mid-label pointers, strictly bounded worst-case CPU work per packet. **Confidence: `HIGH`**.

### ADR-D09-05: WSL2 `cargo-fuzz` + `etherparse` Differential Oracle + `tshark` Golden Harness
- **Context:** Builder runs Windows `stable-x86_64-pc-windows-msvc` (`1.97.1`) with WSL2 `Ubuntu-22.04` available; `cargo-fuzz` / LLVM sanitizers require Linux ELF + `+nightly`.
- **Decision:** Run unit tests + `proptest 1.12.0` + committed `.tsv` golden comparisons natively on Windows and CI; run `cargo-fuzz 0.13.2` (with `netchronos.dict`, ASan/UBSan + `--sanitizer none`, and `etherparse 0.21.1` differential fuzzing), `cargo cov`, and `tshark` golden regeneration in WSL2 with `CARGO_TARGET_DIR` on Linux ext4 (`/tmp/...`).
- **Consequences:** Zero Windows MSVC sanitizer friction, fast fuzz iteration speed on WSL2 ext4, and two independent reference oracles (`etherparse` + `tshark`). **Confidence: `HIGH`**.

---

## Sources
1. [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) — NetChronos Master Project Handbook (Sections 3, 7, 8, 10, 11, 13, 16, 18, 20).
2. Crates.io verified package pages (`2026-12-14`): `zerocopy 0.8.66` ([crates.io/crates/zerocopy](https://crates.io/crates/zerocopy)), `bytemuck 1.25.2` ([crates.io/crates/bytemuck](https://crates.io/crates/bytemuck)), `winnow 1.0.5` ([crates.io/crates/winnow](https://crates.io/crates/winnow)), `nom 8.0.0` ([crates.io/crates/nom](https://crates.io/crates/nom)), `proptest 1.12.0` ([crates.io/crates/proptest](https://crates.io/crates/proptest)), `etherparse 0.21.1` ([crates.io/crates/etherparse](https://crates.io/crates/etherparse)), `cargo-fuzz 0.13.2` ([crates.io/crates/cargo-fuzz](https://crates.io/crates/cargo-fuzz)), `libfuzzer-sys 0.4.13` ([crates.io/crates/libfuzzer-sys](https://crates.io/crates/libfuzzer-sys)), `honggfuzz 0.5.63` ([crates.io/crates/honggfuzz](https://crates.io/crates/honggfuzz)).
3. Rust `std` & Unstable Book: `slice::split_at_checked` (Rust 1.80.0), `slice::split_first_chunk` (Rust 1.77.0), `-Z sanitizer` target matrix ([doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html)), Rust Fuzz Book coverage guide ([rust-fuzz.github.io/book/cargo-fuzz/coverage.html](https://rust-fuzz.github.io/book/cargo-fuzz/coverage.html)).
4. Security Advisories: Wireshark Advisories ([wireshark.org/security/](https://www.wireshark.org/security/)) — `wnpa-sec-2017-26` (`CVE-2017-9345`), `wnpa-sec-2018-21` (`CVE-2018-9258`), `wnpa-sec-2018-29` (`CVE-2018-11356`), `wnpa-sec-2020-12` (`CVE-2020-25862`), `wnpa-sec-2026-34` (`CVE-2026-6527`); NVD entries (`nvd.nist.gov`) for `CVE-2022-3190`, `CVE-2023-0666`, `CVE-2023-0667`, `CVE-2023-2879`, `CVE-2023-6175`, `CVE-2024-4854`, `CVE-2025-13946`, and tcpdump `CVE-2016-7926`, `CVE-2016-7975`, `CVE-2017-12995`, `CVE-2017-13000`, `CVE-2017-13022`, `CVE-2017-13037`, `CVE-2018-14461`, `CVE-2024-2397` (plus RedHat/Debian/SentinelOne advisories for `CVE-2020-8037`).
5. RFC 1035 Section 2.3.4 & Section 4.1.4 (Domain Names — Implementation and Specification, DNS message compression).
6. Wireshark `tshark` Documentation (`-T fields`, `-E occurrence`, `ip.defragment`, `tcp.desegment_tcp_streams`, `tcp.relative_sequence_numbers`).
