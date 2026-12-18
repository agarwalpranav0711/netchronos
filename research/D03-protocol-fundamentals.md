# D03 — Protocol Fundamentals for NetChronos v1 Parsing

**Date:** 2026-12-14  
**Scope:** Wire-format specifications, exact RFC/section citations, parser validation invariants, adversarial malformed-packet cases, `about.md` audit (`snaplen=128` & `PacketMeta`), IPv6 forward-compatibility, and byte-verified Rust unit test vectors for `nc-parse`.  
**Target Environment:** Windows 11 + WSL2 Ubuntu-22.04 (`D:\wsl`), Rust 1.97.1.

> **Epistemic Discipline:** Every normative claim in this document separates **FACT** (directly established by a cited primary standard or `about.md`), **OPINION** (engineering judgment/tradeoff analysis), and **RECOMMENDATION** (concrete action for NetChronos), tagged with confidence (`HIGH` / `MEDIUM` / `LOW`).

---

## Executive Summary

1. **Standard Evolution (`FACT`, HIGH):** RFC 793 is obsolete; **RFC 9293** (Aug 2022) is the authoritative TCP standard, defining `CWR` and `ECE` in the 8-bit Control Bits field. **RFC 9768** (Apr 2026) allocates bit 7 of the 16-bit offset/flags word as `AE` (Accurate ECN), replacing historic ECN-Nonce (`RFC 3540`/`RFC 8311`). **RFC 7323** obsoletes RFC 1323 for Window Scale and Timestamps.
2. **Capture Framing Trap (`FACT`, HIGH):** `about.md` §18 instructs `sudo tcpdump -i any`, which produces `LINKTYPE_LINUX_SLL` (DLT 113, 16-byte pseudo-header) or `LINKTYPE_LINUX_SLL2` (DLT 276, 20-byte pseudo-header) — **not** 14-byte Ethernet II (`LINKTYPE_ETHERNET`, DLT 1). A parser assuming raw Ethernet II will reject every packet from that capture.
3. **`snaplen=128` Math Failure (`FACT`, HIGH):** `about.md` §8 claims `snaplen=128` covers `Eth(14) + IPv4(up to 60) + TCP(up to 60)`, which already sums to **134 bytes** (or **138 bytes** with 802.1Q VLAN) *before* any DNS header or `QNAME`. Even without IP/TCP options, standard UDP DNS queries/responses with realistic cloud/CDN `QNAME`s and EDNS0 `OPT` records (`RFC 6891`) regularly exceed 128 bytes, and DNS-over-TCP (`RFC 1035` §4.2.2) adds 20–60B TCP + 2B length prefix.
4. **`PacketMeta` Schema Gaps (`FACT`, HIGH):** `about.md` §10 lists `TTL`, `TCP window`, `VLAN 0x8100`, `IPv4 fragments`, and `DNS (QR, RCODE, QNAME)` as required v1 fields, yet omits all of them from `PacketMeta` — and leaves `payload_len` ambiguous between captured vs wire length (`seq + payload_len` retransmission math breaks if `caplen` is used!).

---

## Section A — Link-Layer Framing (Ethernet II, 802.1Q, QinQ, LLC/SNAP, FCS & DLT)

### A.1 Frame Format & Length/Type Disambiguation

**FACT (`HIGH`, IEEE Std 802.3; IANA IEEE 802 Numbers / RFC 9542):**  
Every standard Ethernet frame captured under `LINKTYPE_ETHERNET` (DLT 1) begins with 14 bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination MAC (bytes 0..6)               |
+                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |      Source MAC (bytes 6..8)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Source MAC (bytes 8..12)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     EtherType / Length        |   Payload (or 802.1Q Tag)...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

The 2-byte big-endian field at bytes `12..14` discriminates Ethernet II (DIX) from IEEE 802.3 Length framing (IEEE Std 802.3 Clause 3.2.6):

| Value (`u16::from_be_bytes`) | Interpretation | Standards Basis |
|---|---|---|
| `0x0000..=0x05DC` (`0..=1500`) | **IEEE 802.3 Payload Length** (bytes following length field, excluding padding/FCS); typically followed by IEEE 802.2 LLC/SNAP | IEEE 802.3; RFC 1042 |
| `0x05DD..=0x05FF` (`1501..=1535`) | **Undefined / Invalid gap** (never valid EtherType or 802.3 length) | IEEE 802.3 |
| `>= 0x0600` (`>= 1536`) | **Ethernet II EtherType** | IEEE 802.3; IANA |

Key EtherType values (`FACT`, `HIGH`, IANA IEEE 802 Numbers):
- `0x0800`: IPv4
- `0x0806`: ARP
- `0x86DD`: IPv6
- `0x8100`: IEEE 802.1Q Customer VLAN Tag (`C-Tag`)
- `0x88A8`: IEEE 802.1ad Provider Bridging Service VLAN Tag (`S-Tag`, standard QinQ)
- `0x9100` / `0x9200`: Legacy non-standard vendor QinQ TPIDs (seen on older switches; treat as optional/configurable)

### A.2 IEEE 802.1Q & 802.1ad (QinQ) VLAN Tags

**FACT (`HIGH`, IEEE Std 802.1Q Clause 9.3):**  
When bytes `12..14` equal a TPID (`0x8100` or `0x88A8`), a 4-byte VLAN tag occupies the frame before the inner EtherType:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      TPID (0x8100 / 0x88A8)   | PCP |D|      VID (12 bits)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Inner EtherType / Next TPID |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **TPID (16 bits):** `0x8100` (C-Tag) or `0x88A8` (S-Tag).
- **PCP (3 bits, TCI bits `15..13` / `(tci >> 13) & 0x07`):** Priority Code Point (`0..=7`, IEEE 802.1p).
- **DEI (1 bit, `(tci >> 12) & 0x01`):** Drop Eligible Indicator (formerly CFI — Canonical Format Indicator; should be 0 on Ethernet).
- **VID (12 bits, `tci & 0x0FFF`):** VLAN Identifier (`0..=4095`):
  - `VID == 0x000`: Priority-tagged frame (carries PCP/DEI only, no VLAN membership; treat as untagged/default LAN).
  - `VID == 0xFFF`: Reserved by IEEE 802.1Q; must not appear on wire as a configured VLAN.

In QinQ (`IEEE 802.1ad`), an outer `0x88A8` S-Tag is immediately followed by an inner `0x8100` C-Tag (adding `4 + 4 = 8` bytes, moving IPv4 start from offset `14` to offset `22`).

### A.3 IEEE 802.3 + LLC/SNAP (`RFC 1042`)

**FACT (`HIGH`, RFC 1042 §"Packet Format", IEEE 802.2):**  
When the Length/Type field at `12..14` is `<= 1500`, the frame payload starts with an 8-byte LLC+SNAP header if carrying IP:
- **LLC (3 bytes):** `DSAP = 0xAA`, `SSAP = 0xAA`, `Control = 0x03` (Unnumbered Information).
- **SNAP (5 bytes):** 3-byte OUI (typically `0x00 0x00 0x00` for RFC 1042 Ethernet encapsulation) + 2-byte Protocol ID (EtherType, e.g., `0x0800`).
- **OPINION / RECOMMENDATION (`HIGH`):** Real LAN traffic uses Ethernet II (`>= 0x0600`). Do **not** drop `<= 1500` frames silently as parse errors without distinguishing STP/BPDU (`DSAP=0x42`) from LLC/SNAP (`0xAAAA03`). Either check for `0xAA 0xAA 0x03 00 00 00` + 2-byte EtherType (6 lines of Rust) or explicitly return `ParseError::UnsupportedLlc` for non-SNAP 802.3 frames (`STP`, `LLDP` raw).

### A.4 Ethernet FCS & Minimum Frame Padding Trap

**FACT (`HIGH`, IEEE 802.3 Clause 3.2.8; libpcap `pcap-linktype(7)`):**
1. **FCS omission in `libpcap`:** Standard Ethernet adds a 4-byte CRC-32 Frame Check Sequence (FCS) at the end of the frame, making minimum on-wire Ethernet frame size **64 bytes**. However, nearly all OS NIC drivers strip the FCS before passing frames to `AF_PACKET` / `libpcap` (`LINKTYPE_ETHERNET = 1`), so a minimum valid captured Ethernet frame is **60 bytes**, not 64! (Rare hardware capture cards or `LINKTYPE_ETHERNET_MPACKET` / `eth.fcs` config may retain the 4-byte FCS; `libpcap` signals FCS length only in pcapng `epb_flags` or specialized DLTs.)
2. **Ethernet L2 zero-padding (`< 46` byte L3 payload):** Because Ethernet requires at least 46 bytes of payload (60 bytes without FCS), any IPv4+TCP/UDP packet shorter than 46 bytes (e.g., a 40-byte pure TCP ACK with no options: `20B IPv4 + 20B TCP`) is **padded at L2 with 6 trailing zero bytes** (`14 + 40 + 6 = 60` bytes).
   - **CRITICAL INVARIANT:** A parser **MUST** slice the L3 payload using `ip.total_len` (bounded by `slice.len()`), **NEVER** using `frame.len() - 14`! Otherwise, those 6 L2 padding bytes are miscounted as 6 bytes of TCP payload (`payload_len = 6`), poisoning `nc-flow`'s `max_seq_end` tracking!

### A.5 Link-Layer DLT Trap (`tcpdump -i any`)

**FACT (`HIGH`, tcpdump.org linktypes; `about.md` §18 line 717):**  
`about.md` §18 tells the builder to run `sudo tcpdump -i any -w testdata/sample.pcap -c 20000`. On Linux, capturing on `-i any` writes:
- **`LINKTYPE_LINUX_SLL` (DLT 113, 16-byte header):** `pkttype(2B) | hatype(2B) | halen(2B) | addr(8B) | protocol(2B @ bytes 14..16)`.
- **`LINKTYPE_LINUX_SLL2` (DLT 276, 20-byte header, default on modern libpcap/Ubuntu 22.04):** `protocol(2B @ bytes 0..2) | reserved(2B) | if_index(4B) | hatype(2B) | pkttype(1B) | halen(1B) | addr(8B)`.

**RECOMMENDATION (`HIGH`):** `nc-parse` MUST accept the capture's `LinkType` (`DLT_EN10MB = 1`, `DLT_LINUX_SLL = 113`, `DLT_LINUX_SLL2 = 276`, and `DLT_RAW = 101` / `DLT_NULL = 0` for loopback if encountered) rather than hardcoding a 14-byte Ethernet offset.

---

## Section B — IPv4 Header Format & Validation (`RFC 791`, `2474`, `3168`, `6864`, `1812`)

**FACT (`HIGH`, RFC 791 §3.1 "Internet Header Format"):**

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |  DSCP (6b)|ECN|         Total Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |R|D|M|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (0..40 bytes)      |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### B.1 Exact Field Specifications

| Offset (B) | Bits | Field | RFC & Section | Semantics & Parser Rules |
|---|---|---|---|---|
| `0` | `0..4` | **Version** | RFC 791 §3.1; RFC 1122 §3.2.1.1; RFC 1812 §5.2.2 | `(b0 >> 4) == 4`. Reject anything else (`BadIpVersion`). |
| `0` | `4..8` | **IHL** | RFC 791 §3.1; RFC 1812 §5.2.2 | Header length in 32-bit words (`(b0 & 0x0F) * 4` bytes). Valid: `5..=15` (`20..=60` bytes). Reject `< 5` (`BadHeaderLen`) and reject if `ihl_bytes > available.len()`. |
| `1` | `0..6` | **DSCP** | RFC 2474 §3 (replaces RFC 791 ToS) | `b1 >> 2`. Differentiated Services Code Point. Preserve or ignore; never reject reserved DSCP values. |
| `1` | `6..8` | **ECN** | RFC 3168 §5 | `b1 & 0x03`. `00`=Not-ECT, `01`=ECT(1), `10`=ECT(0), `11`=CE (Congestion Experienced). Useful metadata for congestion analysis. |
| `2..4` | `16` | **Total Length** | RFC 791 §3.1; RFC 1812 §5.2.2 | Total IPv4 datagram bytes (header + data). MUST satisfy `total_len >= ihl_bytes`. If `total_len > available.len()`, packet is **snaplen-truncated** (or wire-truncated) — do **not** error if header fits; flag truncation and clamp slice to `available.len()`. If `total_len < available.len()`, trim trailing L2 padding! |
| `4..6` | `16` | **Identification** | RFC 791 §3.1; updated by RFC 6864 §4 | Fragment reassembly ID. Per **RFC 6864 §4**, atomic datagrams (`DF=1, MF=0, Offset=0`) may reuse/zero ID; do NOT treat `id == 0` as malformed. |
| `6..8` | `0..3` | **Flags** | RFC 791 §3.1 | Bit 15 (`0x8000`): Reserved (must be 0; RFC 3514 humorous "evil bit" — ignore or flag anomaly, do not panic). Bit 14 (`0x4000`): **DF** (Don't Fragment). Bit 13 (`0x2000`): **MF** (More Fragments). |
| `6..8` | `3..16` | **Fragment Offset** | RFC 791 §3.1 & §3.2 | `word & 0x1FFF`, measured in **8-octet units** (`byte_offset = frag_off * 8`, max `8191 * 8 = 65528`). |
| `8` | `8` | **TTL** | RFC 791 §3.1 | Hop limit (`0..=255`). Note `TTL == 0` can appear in traceroute/local captures; record as metadata, do not discard. |
| `9` | `8` | **Protocol** | RFC 791 §3.1; IANA Protocol Numbers | `1`=ICMP, `6`=TCP, `17`=UDP, `41`=IPv6-in-IPv4, `47`=GRE, `50`=ESP, `51`=AH. |
| `10..12` | `16` | **Header Checksum** | RFC 791 §3.1; RFC 1071; RFC 1122 §3.2.1.2 | 16-bit one's complement of the one's complement sum of all 16-bit words in the IPv4 header (`0..ihl_bytes`). Sum including checksum must fold to `0xFFFF`. **TX Offload caveat:** locally captured outbound packets often have wrong/placeholder checksums before NIC insertion. |
| `12..16` | `32` | **Source Address** | RFC 791 §3.1 | Big-endian IPv4 address (`u32::from_be_bytes`). |
| `16..20` | `32` | **Destination Address** | RFC 791 §3.1 | Big-endian IPv4 address (`u32::from_be_bytes`). |
| `20..ihl*4` | `0..320` | **Options + Padding** | RFC 791 §3.1; RFC 7126 | Optional `(ihl - 5) * 4` bytes. Single-byte options: End of Option List (`0`), NOP (`1`). Variable-length options: byte 0 = type, byte 1 = length (must be `>= 2` and fit within `ihl_bytes`!). Rarely seen in modern traffic; `nc-parse` v1 should bounds-check and skip (not crash on malformed `opt_len < 2`). |

### B.2 Fragmentation Rules & Attacks (`RFC 791 §3.2`, `RFC 1858`, `RFC 3128`)

**FACT (`HIGH`):**
1. **Non-first fragments (`frag_offset != 0`):** Only the first fragment (`frag_offset == 0`) contains the L4 (TCP/UDP) header. A parser MUST NOT parse `data[ihl_bytes..]` as TCP/UDP when `frag_offset != 0`!
2. **First fragment (`frag_offset == 0 && MF == 1`):** Technically contains the start of L4, **but** under a **Tiny Fragment Attack (`RFC 1858 §3`)**, an attacker sends `frag_offset == 0, MF == 1` with `ip.total_len - ihl_bytes == 8` (only 8 bytes of TCP header: ports, zero flags/seq), pushing TCP flags into fragment 2 (`frag_offset == 1`), or combines it with **Overlapping Fragments (`RFC 3128`)** at `frag_offset >= 2` to evade stateless port/flag filters.
3. **8-byte alignment invariant (`RFC 791 §3.2`):** Any fragment with `MF == 1` MUST have `(total_len - ihl_bytes) % 8 == 0` and `(total_len - ihl_bytes) > 0`; otherwise the packet is malformed.
4. **Offset overflow:** `frag_offset * 8 + (total_len - ihl_bytes)` MUST NOT exceed `65535` (RFC 791 max IPv4 datagram size — classic "Ping of Death" attack!).

---

## Section C — UDP Header Format & Checksum Semantics (`RFC 768`, `RFC 1122`)

**FACT (`HIGH`, RFC 768 "Format" & "Fields"; RFC 1122 §4.1.3.4):**

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Length             |           Checksum            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             data...                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Offset (B) | Size | Field | RFC & Section | Rules |
|---|---|---|---|---|
| `0..2` | 2B | **Source Port** | RFC 768 | Optional; `0` means no reply port specified. |
| `2..4` | 2B | **Destination Port** | RFC 768 | Target service port (e.g., `53` for DNS). |
| `4..6` | 2B | **Length** | RFC 768 | Length in octets of UDP header + data. **Minimum valid value is `8`**. Reject `udp_len < 8` (`BadHeaderLen`). Must satisfy `udp_len <= ip_payload_len` when untruncated! |
| `6..8` | 2B | **Checksum** | RFC 768; RFC 1122 §4.1.3.4 | 16-bit one's complement over 12-byte IPv4 pseudo-header + UDP header + UDP data (virtually padded with one `0x00` byte if `udp_len` is odd). |

### C.1 The Zero Checksum Rule in IPv4 vs IPv6

**FACT (`HIGH`, RFC 768; RFC 1122 §4.1.3.4; RFC 8200 §8.1):**
- In **IPv4**, UDP checksum is **optional**. A transmitted checksum field of `0x0000` explicitly means **"no checksum computed"** — parsers MUST treat `0x0000` as valid/unverified, NOT invalid.
- If the sender *does* compute the UDP checksum and the mathematical one's-complement sum is `0x0000` (`~0xFFFF`), **RFC 768** mandates transmitting **`0xFFFF`** instead so it is not confused with "checksum disabled".
- Contrast with **IPv6 (`RFC 8200 §8.1`)**: UDP checksums are **mandatory** (discard `0x0000`, except specialized tunnels under `RFC 6936`).

---

## Section D — TCP Header Format, Flags & Options (`RFC 9293`, `7323`, `2018`, `9768`)

**FACT (`HIGH`, RFC 9293 §1 & §3.1):**  
**RFC 9293** (August 2022) consolidated 40+ years of errata and updates and **obsoleted RFC 793** (along with RFCs 879, 2873, 6093, 6429, 6528, and 6691, while updating RFCs 1011, 1122, and 5961). **RFC 9768** (April 2026) standardized **More Accurate ECN (`AE`)** by assigning bit 7 of the 16-bit Data Offset/Control field.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |Rsrvd|A|C|E|U|A|P|R|S|F|                               |
| Offset| 3b  |E|W|C|R|C|S|S|Y|I|            Window             |
|  (4b) |     | |R|E|G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options (0..40 bytes)      |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### D.1 Fixed Header Fields (`RFC 9293 §3.1`, `RFC 9768`, IANA TCP Header Flags)

| Offset (B) | Size | Field | RFC & Section | Semantics & Validation |
|---|---|---|---|---|
| `0..2` | 2B | **Source Port** | RFC 9293 §3.1 | Ephemeral or service port. |
| `2..4` | 2B | **Destination Port** | RFC 9293 §3.1 | Service or client port. |
| `4..8` | 4B | **Sequence Number** | RFC 9293 §3.1 | Initial sequence number (if `SYN=1`) or first data octet seq. |
| `8..12` | 4B | **Ack Number** | RFC 9293 §3.1 | Next expected sequence number (meaningful only when `ACK=1`). |
| `12` | `4b + 3b + 1b` | **Data Offset + Rsrvd + AE** | RFC 9293 §3.1; RFC 9768; IANA | High nibble `(b12 >> 4)` = header length in 32-bit words (`5..=15` -> `20..=60` bytes). Reject `< 5` or `data_offset * 4 > ip_payload_len`. Bits `4..6` (`0x0E` of `b12`) = Reserved (must be ignored by receivers). Bit `7` (`0x01` of `b12`) = **`AE`** (Accurate ECN, RFC 9768; formerly ECN-Nonce `NS` in historic RFC 3540 / RFC 8311). |
| `13` | `8b` | **Control Bits (Flags)** | RFC 9293 §3.1; RFC 3168 | `0x80`=**CWR** (Congestion Window Reduced), `0x40`=**ECE** (ECN-Echo), `0x20`=**URG**, `0x10`=**ACK**, `0x08`=**PSH**, `0x04`=**RST**, `0x02`=**SYN**, `0x01`=**FIN**. |
| `14..16` | 2B | **Window** | RFC 9293 §3.1; RFC 7323 §2.3 | Unscaled 16-bit receive window. On non-`SYN` segments after WS negotiation, actual window = `(window as u32) << shift_cnt`. |
| `16..18` | 2B | **Checksum** | RFC 9293 §3.1 | **Mandatory** (never optional). 16-bit one's complement over 12-byte IPv4 pseudo-header (`proto=6`, `tcp_len = ip_payload_len`) + TCP header + payload. |
| `18..20` | 2B | **Urgent Pointer** | RFC 9293 §3.1 | Offset from seq of urgent data end (meaningful only if `URG=1`). |

### D.2 TCP Options (`RFC 9293 §3.2 & §3.7.1`, `RFC 7323`, `RFC 2018`)

Options occupy `tcp[20 .. data_offset * 4]` (0 to 40 bytes).

| Kind | Name | Length | Wire Format | RFC & Section | Validation & Semantics |
|---|---|---|---|---|---|
| `0` | **EOL** (End of Option List) | 1B | `[0x00]` | RFC 9293 §3.1, §3.2 | **Stop parsing options immediately.** Remaining bytes up to `data_offset*4` are zero padding. |
| `1` | **NOP** (No-Operation) | 1B | `[0x01]` | RFC 9293 §3.1, §3.2 | Advance cursor by 1 byte. Used for 4-byte alignment. |
| `2` | **MSS** (Max Segment Size) | 4B | `[0x02, 0x04, MSS_hi, MSS_lo]` | RFC 9293 §3.2, §3.7.1 | Length MUST be `4`. Valid only when `SYN=1` (`MUST-65`). |
| `3` | **Window Scale (`WSopt`)** | 3B | `[0x03, 0x03, shift.cnt]` | RFC 7323 §2.2, §2.3 (obsoletes RFC 1323) | Length MUST be `3`. Valid only when `SYN=1`. **`shift.cnt` MUST be capped at `14`** (`RFC 7323 §2.3` — if `> 14`, log/flag and clamp to `14`, giving max $1\text{ GiB} = 2^{30}$ window). |
| `4` | **SACK-Permitted** | 2B | `[0x04, 0x02]` | RFC 2018 §2 | Length MUST be `2`. Sent only in `SYN` / `SYN-ACK`. |
| `5` | **SACK** (Selective ACK) | `2 + 8*n` | `[0x05, len, (left_u32, right_u32) * n]` | RFC 2018 §3 | Length MUST satisfy `len >= 10 && (len - 2) % 8 == 0` (`n` in `1..=4`; max 3 blocks if 10B `TSopt` also present). Useful for detecting exact gaps/retransmits! |
| `8` | **Timestamps (`TSopt`)** | 10B | `[0x08, 0x0a, TSval_u32, TSecr_u32]` | RFC 7323 §3.2 | Length MUST be `10`. Carries sender clock `TSval` and echoed `TSecr` (valid when `ACK=1`). Enables RTTM without Karn's rule ambiguity. |
| Other | Unknown TLV Option | `len` | `[kind, len, data...]` | RFC 9293 §3.2 | **CRITICAL RULE:** Every option other than `0` and `1` has a 1-byte `len` at `[idx + 1]`. MUST enforce `idx + 1 < opt_end`, `len >= 2`, and `idx + len <= opt_end`. **If `len == 0` is not rejected, `idx += len` causes an infinite loop DoS!** |

---

## Section E — Basic DNS Message Format & Compression Safety (`RFC 1035`, `6891`, `9267`)

### E.1 Transport Framing: UDP vs TCP (`RFC 1035 §4.2.1 & §4.2.2`, `RFC 7766`)

**FACT (`HIGH`):**
- **UDP port 53 (`RFC 1035 §4.2.1`):** Raw DNS message starts immediately at UDP payload byte `0`. Legacy UDP limit was **512 bytes** (sets `TC=1` if exceeded); EDNS0 (`RFC 6891 §6.2.3`) negotiates larger UDP sizes (commonly `1232` or `4096`).
- **TCP port 53 (`RFC 1035 §4.2.2`, updated by `RFC 7766`):** Every DNS message over TCP is prefixed by a **2-byte big-endian message length** (`dns_msg_len`), and the 12-byte DNS header starts at TCP payload offset `2`! Furthermore, TCP is a byte stream: a single TCP segment may carry a partial DNS message, a continuation chunk without the 2-byte prefix, or multiple pipelined DNS messages.
- **OPINION / RECOMMENDATION (`HIGH`):** On TCP port 53, only attempt single-packet DNS parsing when `tcp_payload.len() >= 14` AND `(seq` indicates initial message OR `u16::from_be_bytes([p[0], p[1]]) + 2 <= tcp_payload.len())` with plausible header sanity; never blindly treat TCP payload byte `0` as DNS `ID`! Also remember DoT (TCP port `853`) and DoH (TCP/QUIC port `443`) are TLS-encrypted and not plaintext DNS.

### E.2 DNS Header Format (`RFC 1035 §4.1.1`, `RFC 4035`, `RFC 6895`)

12 fixed bytes (`0..12`):

```text
                                 1  1  1  1  1  1
   0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                       |  bytes 0..2
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA| Z|AD|CD|   RCODE   |  bytes 2..4
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |  bytes 4..6
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                    |  bytes 6..8
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                    |  bytes 8..10
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                    |  bytes 10..12
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

- **`QR` (bit 15 / `b2 >> 7`):** `0` = Query, `1` = Response.
- **`Opcode` (4 bits, `(b2 >> 3) & 0x0F`):** `0` = Standard Query, `2` = Status, `4` = Notify, `5` = Update.
- **`AA` (`0x04` of `b2`):** Authoritative Answer. **`TC` (`0x02`):** Truncated. **`RD` (`0x01`):** Recursion Desired.
- **`RA` (`0x80` of `b3`):** Recursion Available. **`Z` (`0x40`):** Reserved (must be 0).
- **`AD` (`0x20` of `b3`) & `CD` (`0x10` of `b3`):** DNSSEC Authentic Data & Checking Disabled (`RFC 4035`, updating RFC 1035 `Z` bits).
- **`RCODE` (4 bits, `b3 & 0x0F`):** `0`=NOERROR, `1`=FORMERR, `2`=SERVFAIL, `3`=NXDOMAIN, `4`=NOTIMP, `5`=REFUSED (`RFC 1035 §4.1.1`, `RFC 6895`).
- **EDNS0 Extended RCODE nuance (`RFC 6891 §6.1.3`):** Modern DNS queries/responses usually set `ARCOUNT >= 1` and append an `OPT` pseudo-RR (`TYPE = 41`) at the end of the message; its 32-bit TTL field holds `[EXTENDED-RCODE (8b) | VERSION (8b) | DO (1b) | Z (15b)]`, forming a 12-bit RCODE `(ext_rcode << 4) | header_rcode`. Under `snaplen=128`, the `OPT` record at the tail of a response is often truncated off, meaning v1 only reliably observes the base 4-bit `RCODE` (sufficient for `SERVFAIL=2`, `NXDOMAIN=3`, `REFUSED=5`, though `BADVERS=16` looks like `NOERROR=0` without `OPT`!).

### E.3 Question Section, Labels, & Compression Pointers (`RFC 1035 §2.3.4, §4.1.2, §4.1.3, §4.1.4`, `RFC 9267`)

- **Question Entry (`RFC 1035 §4.1.2`):** Variable-length `QNAME` + `QTYPE` (2B: `1`=A, `2`=NS, `5`=CNAME, `15`=MX, `16`=TXT, `28`=AAAA, `65`=HTTPS) + `QCLASS` (2B: `1`=IN).
- **Label Byte Tagging (`RFC 1035 §2.3.4 & §4.1.4`):**
  - Top 2 bits **`00`** (`0x00..=0x3F`): Standard label of length `len = tag & 0x3F` (`0..=63` octets). `0x00` terminates the name (root label).
  - Top 2 bits **`11`** (`0xC0..=0xFF`): **2-byte Compression Pointer!** Offset is `((b0 & 0x3F) as usize) << 8 | (b1 as usize)` — measured from **byte 0 of the DNS header** (NOT Ethernet offset 0, NOT TCP 2-byte prefix offset 0!). Terminates the current label sequence immediately (never followed by `0x00`).
  - Top 2 bits **`01`** or **`10`** (`0x40..=0xBF`): Invalid/unsupported (`RFC 6891 §3` marked RFC 2671 extended labels Historic). Reject immediately (`MalformedDnsName`).
- **Size Limits (`RFC 1035 §2.3.4`):** Individual label `<= 63` bytes; total wire domain name (all length bytes + label bytes + root `0x00`) `<= 255` bytes.
- **Compression Loop & Out-of-Bounds Defense (`RFC 9267`):**
  1. Pointer offset `target` MUST satisfy `target >= 12` (never point into the 12-byte DNS header!) and `target < current_pos` (**backward-only rule per RFC 9267** — structurally eliminates cycles!).
  2. Even if tolerating non-RFC-9267 forward pointers from weird servers, cap total pointer jumps per name (e.g., `MAX_JUMPS = 16`) AND track `expanded_len <= 255` bytes (RFC 1035 §2.3.4).
  3. Only advance the sequential message cursor on the **first** jump (after consuming the 2-byte pointer `c0 xx`), while reading labels along the jumped target!

---

## Section F — Validation Matrix & Malformed / Adversarial Packet Catalog

**FACT + RECOMMENDATION (`HIGH`):** Every check below maps an untrusted input anomaly to exact Rust parser behavior so `nc-parse` **never panics, never loops infinitely, and never reads out of bounds**.

| Layer | Malformed / Adversarial Input | RFC / Source | Failure Mode in Naive Parsers | Required `nc-parse` Rule |
|---|---|---|---|---|
| **L2** | Frame `< 14` bytes (or `< 18` after `0x8100`) | IEEE 802.3 | Slice panic `data[12..14]` | Return `Err(ParseError::TooShort)` |
| **L2** | `EtherType` in `1501..=1535` (`0x05DD..=0x05FF`) | IEEE 802.3 | Misinterpreted as EtherType | Return `Err(ParseError::InvalidEtherType)` |
| **L2** | VLAN tag bomb (e.g., 50x `0x8100` tags) | IEEE 802.1Q | CPU DoS / stack overflow | Cap VLAN stack depth at `MAX_VLAN_DEPTH = 2` (or `4`); return `Err(ParseError::VlanDepthExceeded)` |
| **L2** | Trailing Ethernet padding (`frame.len() == 60`, `ip.total_len == 40`) | IEEE 802.3 | L2 padding counted as TCP payload | Slice IP payload strictly to `min(rem.len(), ip.total_len)` |
| **IPv4** | `version != 4` | RFC 791 §3.1, 1122 §3.2.1.1 | Corrupt field offsets | Return `Err(ParseError::BadIpVersion)` |
| **IPv4** | `ihl < 5` (especially `ihl == 0`) | RFC 791 §3.1, 1812 §5.2.2 | Infinite loop or `total_len - ihl*4` underflow | Enforce `ihl >= 5 && ihl * 4 <= rem.len()`; else `BadHeaderLen` / `TooShort` |
| **IPv4** | `total_len < ihl * 4` | RFC 1812 §5.2.2 | Integer underflow panic (`payload_len`) | Enforce `total_len >= ihl * 4`; else `Err(ParseError::BadTotalLen)` |
| **IPv4** | `total_len > rem.len()` (snaplen truncation) | libpcap / `about.md` §10 | Out-of-bounds panic or silent drop | **Do NOT error** if L3 header fits: set `IS_TRUNCATED` flag, compute wire `payload_len` from `total_len`, parse L4 headers from `rem` if enough bytes remain |
| **IPv4** | `frag_offset != 0` (non-first fragment) | RFC 791 §3.2 | Garbage parsed as TCP/UDP ports | Set `IS_FRAGMENT` flag, **skip L4**, return `Ok` with ports/seq/ack = 0 |
| **IPv4** | Tiny / overlapping fragment (`MF=1, off=0, ip_payload < 20` or `(ip_payload % 8) != 0` or `off*8 + ip_payload > 65535`) | RFC 1858, RFC 3128, RFC 791 §3.2 | Firewall bypass / Ping-of-Death | Flag `IS_FRAGMENT`; do not parse TCP unless `ip_payload >= 20` and `captured_l4 >= 20`; reject `off*8 + payload > 65535` |
| **IPv4** | Invalid IP option length (`opt_len < 2`) | RFC 791 §3.1 | Infinite loop in option walker | Validate `opt_len >= 2 && idx + opt_len <= ihl_bytes` |
| **IPv4/L4** | Bad or `0x0000` checksum on locally captured TX packet | RFC 791, RFC 9293 | Drops 100% of host-originated TX packets due to NIC checksum offload | **Verify optionally / record `BAD_CHECKSUM` bit**, never drop by default |
| **UDP** | `udp_len < 8` or `udp_len > ip_wire_payload_len` | RFC 768 | Underflow in `udp_len - 8` | Return `Err(ParseError::BadHeaderLen)` |
| **UDP** | `checksum == 0x0000` over IPv4 | RFC 768, 1122 §4.1.3.4 | Falsely flagged as corrupt | Treat `0x0000` as "checksum omitted" (valid in IPv4) |
| **TCP** | `data_offset < 5` or `data_offset * 4 > ip_wire_payload_len` | RFC 9293 §3.1 | Underflow / reading past packet | Return `Err(ParseError::BadHeaderLen)` |
| **TCP** | Option `len == 0` or `len == 1` (not Kind 0/1) | RFC 9293 §3.2 | **Infinite loop (`idx += 0`)** | Reject `len < 2 || idx + len > tcp_hdr_len` (`MalformedTcpOption`) |
| **TCP** | `WSopt` `shift.cnt > 14` | RFC 7323 §2.3 | Huge shift UB / overflow (`1u32 << 255`) | Clamp to `14` (or record anomaly flag) |
| **TCP** | `SACK` len not `2 + 8*n` (`len < 10 || (len-2)%8 != 0`) | RFC 2018 §3 | Partial block read / panic | Return `Err(ParseError::MalformedTcpOption)` |
| **DNS** | Compression pointer loop (`C0 0C` at offset 12, or mutual loop) | RFC 1035 §4.1.4, RFC 9267 | **Infinite loop CPU DoS** | Enforce `target >= 12 && target < cur_pos` (RFC 9267) + `jumps <= 16` + `name_len <= 255` |
| **DNS** | Label byte `0x40..=0xBF` (bits `01` or `10`) | RFC 1035 §4.1.4, RFC 6891 §3 | Misread as huge label or pointer | Return `Err(ParseError::MalformedDnsName)` |
| **DNS** | `QDCOUNT = 65535` on 12B packet | RFC 1035 §4.1.1 | O(65535) loop / allocation DoS | Only parse `Question[0]` (if `qdcount >= 1`) after bounds check; never loop `0..qdcount` unboundedly |
| **DNS** | TCP port 53 payload parsed without 2-byte length prefix | RFC 1035 §4.2.2, RFC 7766 | Garbage `ID`/`Flags` from length bytes | Check `len_prefix = u16::from_be_bytes` on TCP/53; handle continuation segments gracefully |

---

## Section G — Critical Audit of `about.md` Section 10 (`snaplen=128` & `PacketMeta`)

### G.1 Byte-Budget Challenge: Why `snaplen=128` Breaks NetChronos v1

**FACT (`HIGH`, `about.md` §8 line 222 vs §10 lines 358–365):**  
`about.md` §8 asserts:
> *"`snaplen`: 96 to 128 bytes is enough for headers (Ethernet 14 + IPv4 up to 60 + TCP up to 60). Use 128."*

Let's check the exact arithmetic:

| Protocol Stack Scenario | Exact Byte Math | Fits in `128B`? |
|---|---|---|
| **Max L2 + L3 + L4 (no VLAN, max options)** | `14 (Eth) + 60 (IPv4 max) + 60 (TCP max)` = **134 bytes** | **NO (-6B)** |
| **Max L2 + 802.1Q + L3 + L4** | `14 (Eth) + 4 (VLAN) + 60 (IPv4) + 60 (TCP)` = **138 bytes** | **NO (-10B)** |
| **QinQ + Standard IPv4 + Typical Linux SYN** | `14 (Eth) + 8 (QinQ) + 20 (IPv4) + 40 (TCP w/ opts)` = **82 bytes** | YES |
| **Typical UDP DNS Query (`www.example.com`)** | `14 (Eth) + 20 (IPv4) + 8 (UDP) + 12 (DNS Hdr) + 17 (QNAME) + 4 (QTYPE/CLASS)` = **75 bytes** | YES |
| **UDP DNS Query for Realistic Cloud/CDN Domain** | `14 + 4 (VLAN) + 20 + 8 + 12 + 52 (ec2-54-123-45-67.us-west-2.compute.amazonaws.com) + 4` = **114 bytes** (leaving 14B before truncation; a 75-byte QNAME pushes total to **137 bytes**) | **FRAGILE / OFTEN NO** |
| **UDP DNS Response (Question + 1 Answer + EDNS0 OPT)** | `58 (Eth+VLAN+IP+UDP+DNS) + 56 (Q) + 16 (A RR) + 11 (OPT RR)` = **141 bytes** (and Extended RCODE sits in the `OPT` RR at the very end!) | **NO (-13B)** |
| **DNS over TCP (`RFC 1035 §4.2.2`)** | `14 + 20 + 32 (TCP+TSopt) + 2 (TCP DNS len) + 12 (DNS Hdr) + 56 (Q)` = **136 bytes** | **NO (-8B)** |
| **Stretch Goal: TLS 1.3 ClientHello SNI (`about.md` §27)** | `14 + 20 + 32 (TCP) + ~140–220 bytes to SNI extension` = **206–286+ bytes** | **NO** |

**OPINION (`HIGH`):** `snaplen=128` is a false economy in NetChronos! Remember `about.md`'s own architecture (§7, §12): the `snaplen` raw bytes **are never written to columnar storage** — they live only momentarily inside the fixed SPSC ring buffer between Capture Thread and Writer Thread!
- Ring RAM cost with `65,536` slots:
  - `snaplen = 128` (192B slot): `12.0 MiB`
  - `snaplen = 256` (320B slot): `20.0 MiB` (+8 MiB total RAM, **0 bytes/pkt** extra disk!)
  - `snaplen = 512` (576B slot): `36.0 MiB` (+24 MiB total RAM, captures **entire RFC 1035 512B UDP DNS payloads** including Answers + EDNS0 `OPT`, worst-case `Eth+QinQ+60B IPv4+60B TCP`, AND nearly all TLS ClientHello SNIs!).

**RECOMMENDATION (`HIGH`):** Raise default `snaplen` from `128` to **`256` bytes** (minimum safe v1) or **`512` bytes** (recommended when DNS responses / EDNS0 / future TLS SNI matter). Keep `128` only as an explicit CLI flag `--snaplen 128` for micro-benchmarks.

### G.2 `PacketMeta` Schema Audit (`about.md` §10 lines 381–395)

`about.md` §10 proposes:

```rust
#[derive(Copy, Clone)]
pub struct PacketMeta {
    pub ts_us: u64,       // 8B
    pub wire_len: u32,    // 4B
    pub src_ip: u32,      // 4B
    pub dst_ip: u32,      // 4B
    pub src_port: u16,    // 2B
    pub dst_port: u16,    // 2B
    pub proto: u8,        // 1B
    pub tcp_flags: u8,    // 1B
    pub seq: u32,         // 4B
    pub ack: u32,         // 4B
    pub payload_len: u16, // 2B
}
```

**FACT (`HIGH`):**
1. **Size claim discrepancy:** Sum of fields is `8+4+4+4+2+2+1+1+4+4+2 = 36` bytes, padded by Rust (`align 8` from `u64`) to **40 bytes** in memory — not `~32` bytes as `about.md` §12 line 509 estimates.
2. **Missing required v1 fields (`about.md` §10 lines 360–365 vs `PacketMeta`):**
   - **DNS (`id`, `QR`, `RCODE`, `QNAME`):** Completely absent from `PacketMeta`, even though §13 line 542 aggregates `dns_errors` per bucket!
   - **IPv4 Fragment Flag (`frag_offset`, `MF`):** Absent! §10 line 372 says *"Mark others as fragments and do not parse transport"*, yet without an `IS_FRAGMENT` bit in `PacketMeta`, `nc-flow` mistakes non-first fragments for flow `(src_ip, dst_ip, 0, 0, proto)`!
   - **`window: u16` and `ttl: u8`:** Explicitly listed in §10's "Fields you need" table, completely missing from `PacketMeta`.
   - **VLAN ID (`vlan_id: u16`):** §10 line 360 handles `0x8100`, then throws away the VID (`0..4095`). Overlapping RFC 1918 subnets across VLANs will collide in `nc-flow`.
   - **TCP `AE` bit (`RFC 9768`) & TCP Options (`MSS`, `WSopt`, `TSval`/`TSecr`):** `tcp_flags: u8` holds only byte 13 (`CWR..FIN`); `AE` lives in byte 12 bit 0 (`0x01`). Also `nc-flow` cannot scale windows (`WSopt`) or match timestamp RTT (`TSval`/`TSecr`) if options are discarded.
   - **CRITICAL BUG — `payload_len` semantics (`wire_payload_len` vs `cap_payload_len`):** `about.md` §11 line 425 computes `max_seq_end = seq + payload_len`. With `snaplen=128` (or `256` or `512`), a 1460-byte TCP segment is truncated in the ring slot. If `nc-parse` computes `payload_len` from `captured_slice.len()`, every TCP data packet > `snaplen` gets the WRONG `payload_len`, breaking both `max_seq_end` retransmit detection and ACK-to-data RTT matching! `payload_len` **MUST** be the **wire L4 payload length** (`ip.total_len - ip_hdr_len - l4_hdr_len`), and truncation is tracked separately via a flag bit (or `cap_len: u16`).

**RECOMMENDATION (`HIGH`):** Split hot metadata cleanly into a **48-byte `Copy` `PacketMeta`** (zero heap alloc, nicely cache-aligned) plus an **optional zero-alloc `ParsedDns<'a>` view** returned alongside it only for port 53 packets:

```rust
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub ts_us: u64,        // 8B
    pub wire_len: u32,     // 4B (wire length reported by pcap/L2)
    pub src_ip: u32,       // 4B
    pub dst_ip: u32,       // 4B
    pub seq: u32,          // 4B (TCP seq, or IPv4 id+frag if IS_FRAGMENT)
    pub ack: u32,          // 4B (TCP ack, or TSval/extra)
    pub src_port: u16,     // 2B
    pub dst_port: u16,     // 2B
    pub payload_len: u16,  // 2B (TRUE WIRE L4 payload len = ip.total_len - ip_hdr - l4_hdr)
    pub cap_len: u16,      // 2B (actual captured bytes in slot, enables snaplen check)
    pub window: u16,       // 2B (TCP window)
    pub vlan_id: u16,      // 2B (0 = untagged / priority-only; 1..=4094 = VID)
    pub proto: u8,         // 1B (IPv4 protocol: 6=TCP, 17=UDP, 1=ICMP)
    pub tcp_flags: u8,     // 1B (byte 13: CWR..FIN)
    pub ttl: u8,           // 1B
    pub meta_flags: u8,    // 1B bitmask: bit0=IS_FRAGMENT, bit1=MF, bit2=HAS_VLAN,
                           //    bit3=IS_TRUNCATED, bit4=TCP_AE, bit5=BAD_CKSUM,
                           //    bit6=IS_DNS, bit7=DNS_ERR (QR=1 && RCODE!=0)
    pub dns_rcode: u8,     // 1B (lower 4b RCODE if IS_DNS, else 0)
    pub tcp_ws_shift: u8,  // 1B (WSopt shift.cnt on SYN, 0xFF if absent)
    pub _pad: [u8; 2],     // 2B explicit padding -> exact 48 bytes
}
```
*(Exact sum: `8 + 4*5 + 2*6 + 1*8 = 8 + 20 + 12 + 8 = 48` bytes, 0 hidden padding!)*

---

## Section H — Zero-Copy Rust Parser Architecture (`nc-parse`)

**OPINION + RECOMMENDATION (`HIGH`):** `nc-parse` needs `#![forbid(unsafe_code)]`, zero heap allocations, and a single tiny bounds-checked cursor helper so no offset math is duplicated across layers.

```rust
pub struct SliceCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    #[inline]
    pub fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }
    #[inline]
    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or(ParseError::TooShort)?;
        let slice = self.buf.get(self.pos..end).ok_or(ParseError::TooShort)?;
        self.pos = end;
        Ok(slice)
    }
    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.read_bytes(1)?[0])
    }
    #[inline]
    pub fn read_u16_be(&mut self) -> Result<u16, ParseError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    #[inline]
    pub fn read_u32_be(&mut self) -> Result<u32, ParseError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}
```

### Design Invariants for Zero-Copy DNS QNAME Parsing
- **Do not allocate a `String` on the hot path.** Provide a stack-allocated fixed buffer `DnsNameBuf { bytes: [u8; 255], len: u8 }` (`Copy`, 256 bytes, only initialized when `src_port == 53 || dst_port == 53`), OR parse lazily on demand when logging/storing DNS events.
- **Keep `dns_msg: &'a [u8]` anchored at DNS byte 0** so compression pointers `((b0 & 0x3F) << 8) | b1` index directly into `dns_msg` — never relative to the Ethernet slice!
- **Distinguish `ParseError` variants clearly:**
  - `TooShort` (truncated inside required header)
  - `UnsupportedLinkType(u32)`
  - `UnsupportedEtherType(u16)` (e.g., ARP `0x0806` — count separately from corrupted packets!)
  - `UnsupportedIpVersion(u8)` (e.g., IPv6 `6` in v1 — count separately from corrupt bytes!)
  - `UnsupportedProto(u8)` (e.g., IGMP, GRE)
  - `BadHeaderLen` (`ihl < 5`, `tcp_data_offset < 5`, `udp_len < 8`)
  - `BadTotalLen` (`ip_total_len < ihl_bytes`, `udp_len > ip_wire_payload_len`, `tcp_hdr_len > ip_wire_payload_len`)
  - `VlanDepthExceeded`
  - `MalformedTcpOption`
  - `MalformedDnsName` / `DnsPointerLoop` / `DnsOutOfBounds`

---

## Section I — What Changes Later for IPv6 (`RFC 8200`)

**FACT (`HIGH`, RFC 8200 §§3, 4, 4.1, 4.5, 4.7, 8.1; RFC 4302; RFC 9098):**  
When NetChronos adds IPv6 (Stretch Goal 2 in `about.md` §27), five structural changes hit `nc-parse`, `PacketMeta`, and `nc-store`:

1. **Fixed 40-Byte Base Header (`RFC 8200 §3`):** No IHL field, no IP options in base header, **no IPv6 header checksum** (removed to speed router forwarding).
   - `Version` (4b = 6), `Traffic Class` (8b: 6b DSCP + 2b ECN), `Flow Label` (20b), **`Payload Length`** (16b — counts octets *after* the 40-byte base header, **unlike** IPv4 `Total Length` which includes the header! If `Payload Length == 0` and Next Header == `0` Hop-by-Hop, check for Jumbo Payload Option per `RFC 2675`), `Next Header` (8b), `Hop Limit` (8b), `Src Address` (128b), `Dst Address` (128b).
2. **Extension Header Linked-List Chain (`RFC 8200 §4 & §4.1`):** Instead of fixed `ihl * 4` skipping, IPv6 chains variable extension headers via `Next Header` before reaching TCP (`6`), UDP (`17`), or ICMPv6 (`58`):
   - Recommended order (`§4.1`): Hop-by-Hop (`0`, must be first if present) -> Destination Options (`60`) -> Routing (`43`) -> Fragment (`44`) -> AH (`51`) -> ESP (`50`) -> Destination Options (`60`) -> Upper-Layer.
   - **Length formula trap:** Hop-by-Hop (`0`), Routing (`43`), Destination Options (`60`), and Mobility (`135`) use `(hdr_ext_len + 1) * 8` bytes. **EXCEPTIONS:**
     - **Fragment Header (`44`, `RFC 8200 §4.5`):** Fixed **8 bytes**; byte 1 is `Reserved` (NOT a length!), bytes `2..4` hold `[Frag Offset (13b) | Res (2b) | M (1b)]`, bytes `4..8` hold 32-bit `Identification`. Fragmentation is source-only in IPv6.
     - **Authentication Header (`51`, `RFC 4302 §2.2`):** Byte 1 is `Payload Len` in **32-bit words minus 2**, so length = `(payload_len + 2) * 4` bytes!
     - **ESP (`50`):** Encrypted payload — opaque to header-only parsers; stop L4 parsing here.
     - **No Next Header (`59`, `RFC 8200 §4.7`):** Valid termination with no L4 header.
   - **DoS defense (`RFC 9098`):** Cap extension header chain walk (e.g., `MAX_EXT_HEADERS = 8`) to stop malformed/adversarial chains, and note `snaplen=128` fails catastrophically if 40B IPv6 + extension headers + TCP options + DNS are present!
3. **Mandatory UDP Checksum (`RFC 8200 §8.1`):** IPv6 pseudo-header is 40 bytes (`Src 16B + Dst 16B + Upper-Layer Packet Length 4B + Zero 3B + Next Header 1B`). UDP checksum `0x0000` is **illegal** in IPv6 (unless `RFC 6936` tunnel exceptions).
4. **Schema Widening:** `src_ip`/`dst_ip` grow from `u32` (4B each) to `u128` / `[u8; 16]` (16B each), adding +24B per row unless dictionary-encoded in `nc-store`.

---

## Section J — Byte-Verified Annotated Hex Dumps (Rust Unit Test Vectors)

Every byte offset, total length, IPv4 checksum, UDP/TCP checksum (including 12-byte IPv4 pseudo-header), and DNS pointer offset below has been mathematically verified.

### Test Vector 1: Ethernet II + IPv4 + TCP SYN with Linux Options (`74` bytes)

- **Stack:** Ethernet II (`14B`) -> IPv4 (`20B`, `IHL=5`, `TotalLen=60`, `DF=1`, `TTL=64`, `Proto=6`) -> TCP (`40B`, `DataOffset=10`, `SYN=1`, `Win=64240`, Options: `MSS=1460`, `SACK-Perm`, `TSopt`, `NOP`, `WS=7`)
- **Flow:** `192.168.1.100:54321 -> 93.184.216.34:443`
- **Checksums Verified:** IPv4 Header Checksum = `0x268f`; TCP Checksum = `0xd228`

```rust
/// Ethernet II (14B) + IPv4 (20B) + TCP SYN w/ 20B Options (40B) = 74 bytes.
pub const VEC_ETH_IPV4_TCP_SYN: [u8; 74] = [
    // [0..14] Ethernet II Header (14B)
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // [0..6]   Dst MAC: 00:11:22:33:44:55
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // [6..12]  Src MAC: 66:77:88:99:aa:bb
    0x08, 0x00,                         // [12..14] EtherType: 0x0800 (IPv4)

    // [14..34] IPv4 Header (20B, RFC 791 §3.1)
    0x45, 0x00,                         // [14..16] Ver=4, IHL=5 (20B), DSCP=0, ECN=0
    0x00, 0x3c,                         // [16..18] Total Length = 60 (20B IPv4 + 40B TCP)
    0x1c, 0x46,                         // [18..20] Identification = 0x1c46 (7238)
    0x40, 0x00,                         // [20..22] Flags=DF (0x4000), Frag Offset = 0
    0x40, 0x06,                         // [22..24] TTL = 64, Protocol = 6 (TCP)
    0x26, 0x8f,                         // [24..26] Header Checksum = 0x268f (verified)
    0xc0, 0xa8, 0x01, 0x64,             // [26..30] Src IP = 192.168.1.100
    0x5d, 0xb8, 0xd8, 0x22,             // [30..34] Dst IP = 93.184.216.34

    // [34..74] TCP Header (40B = 20B fixed + 20B options, RFC 9293 §3.1)
    0xd4, 0x31,                         // [34..36] Src Port = 54321
    0x01, 0xbb,                         // [36..38] Dst Port = 443
    0x11, 0x22, 0x33, 0x44,             // [38..42] Seq = 0x11223344
    0x00, 0x00, 0x00, 0x00,             // [42..46] Ack = 0
    0xa0, 0x02,                         // [46..48] DataOff=10 (40B), Rsrvd=0, AE=0, Flags=0x02 (SYN)
    0xfa, 0xf0,                         // [48..50] Window = 64240
    0xd2, 0x28,                         // [50..52] Checksum = 0xd228 (verified w/ pseudo-hdr)
    0x00, 0x00,                         // [52..54] Urgent Pointer = 0
    // [54..74] TCP Options (20B)
    0x02, 0x04, 0x05, 0xb4,             // [54..58] MSS: Kind=2, Len=4, MSS=1460 (RFC 9293 §3.2)
    0x04, 0x02,                         // [58..60] SACK-Permitted: Kind=4, Len=2 (RFC 2018 §2)
    0x08, 0x0a,                         // [60..62] Timestamps: Kind=8, Len=10 (RFC 7323 §3.2)
    0x12, 0x34, 0x56, 0x78,             // [62..66]   TSval = 0x12345678
    0x00, 0x00, 0x00, 0x00,             // [66..70]   TSecr = 0x00000000
    0x01,                               // [70]     NOP: Kind=1 (RFC 9293 §3.2)
    0x03, 0x03, 0x07,                   // [71..74] Window Scale: Kind=3, Len=3, shift=7 (RFC 7323 §2.2)
];
// Expected PacketMeta: proto=6, src_port=54321, dst_port=443, tcp_flags=0x02,
// seq=0x11223344, ack=0, window=64240, payload_len=0, tcp_ws_shift=7, ttl=64.
```

---

### Test Vector 2: Ethernet II + 802.1Q VLAN (`0x8100`) + IPv4 + UDP + DNS Response w/ Compression Pointer (`95` bytes)

- **Stack:** Ethernet II (`14B`) -> 802.1Q (`4B`, `TPID=0x8100`, `PCP=3`, `DEI=0`, `VID=100`) -> IPv4 (`20B`, `TotalLen=77`, `TTL=58`, `Proto=17`) -> UDP (`8B`, `Len=57`) -> DNS (`49B`: Header `12B` + Question `www.example.com` `21B` + Answer RR `16B` using compression pointer `0xC0 0x0C` -> offset `12`)
- **Flow:** `8.8.8.8:53 -> 192.168.1.100:54322`
- **Checksums Verified:** IPv4 Header Checksum = `0xc2b6`; UDP Checksum = `0x61ef` (with virtual 1-byte `0x00` pad after byte 94)

```rust
/// Eth (14B) + 802.1Q VID=100 (4B) + IPv4 (20B) + UDP (8B) + DNS Response (49B) = 95 bytes.
pub const VEC_ETH_VLAN_IPV4_UDP_DNS_PTR: [u8; 95] = [
    // [0..18] Ethernet II + IEEE 802.1Q Tag (18B)
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // [0..6]   Dst MAC
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // [6..12]  Src MAC
    0x81, 0x00,                         // [12..14] TPID = 0x8100 (IEEE 802.1Q)
    0x60, 0x64,                         // [14..16] TCI: PCP=3 (011), DEI=0, VID=100 (0x064)
    0x08, 0x00,                         // [16..18] Inner EtherType = 0x0800 (IPv4)

    // [18..38] IPv4 Header (20B)
    0x45, 0x00,                         // [18..20] Ver=4, IHL=5 (20B), DSCP/ECN=0
    0x00, 0x4d,                         // [20..22] Total Length = 77 (20B IPv4 + 8B UDP + 49B DNS)
    0xab, 0xcd,                         // [22..24] Identification = 0xabcd
    0x40, 0x00,                         // [24..26] Flags=DF, Frag Offset = 0
    0x3a, 0x11,                         // [26..28] TTL = 58, Protocol = 17 (UDP)
    0xc2, 0xb6,                         // [28..30] Header Checksum = 0xc2b6 (verified)
    0x08, 0x08, 0x08, 0x08,             // [30..34] Src IP = 8.8.8.8
    0xc0, 0xa8, 0x01, 0x64,             // [34..38] Dst IP = 192.168.1.100

    // [38..46] UDP Header (8B, RFC 768)
    0x00, 0x35,                         // [38..40] Src Port = 53 (DNS)
    0xd4, 0x32,                         // [40..42] Dst Port = 54322
    0x00, 0x39,                         // [42..44] UDP Length = 57 (8B UDP + 49B DNS)
    0x61, 0xef,                         // [44..46] UDP Checksum = 0x61ef (verified w/ pseudo-hdr)

    // [46..95] DNS Message (49B; DNS offset 0 begins at frame byte 46)
    // DNS [0..12] Header (RFC 1035 §4.1.1)
    0x12, 0x34,                         // [46..48] DNS+0..2:   ID = 0x1234
    0x81, 0x80,                         // [48..50] DNS+2..4:   Flags: QR=1, RD=1, RA=1, RCODE=0 (NOERROR)
    0x00, 0x01,                         // [50..52] DNS+4..6:   QDCOUNT = 1
    0x00, 0x01,                         // [52..54] DNS+6..8:   ANCOUNT = 1
    0x00, 0x00,                         // [54..56] DNS+8..10:  NSCOUNT = 0
    0x00, 0x00,                         // [56..58] DNS+10..12: ARCOUNT = 0
    // DNS [12..33] Question Section (21B, RFC 1035 §4.1.2)
    0x03, 0x77, 0x77, 0x77,             // [58..62] DNS+12..16: "\x03www"
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // [62..70] DNS+16..24: "\x07example"
    0x03, 0x63, 0x6f, 0x6d,             // [70..74] DNS+24..28: "\x03com"
    0x00,                               // [74]     DNS+28:     root label 0x00
    0x00, 0x01,                         // [75..77] DNS+29..31: QTYPE = 1 (A)
    0x00, 0x01,                         // [77..79] DNS+31..33: QCLASS = 1 (IN)
    // DNS [33..49] Answer RR (16B, RFC 1035 §4.1.3 & §4.1.4)
    0xc0, 0x0c,                         // [79..81] DNS+33..35: NAME pointer -> DNS+12 ("www.example.com")
    0x00, 0x01,                         // [81..83] DNS+35..37: TYPE = 1 (A)
    0x00, 0x01,                         // [83..85] DNS+37..39: CLASS = 1 (IN)
    0x00, 0x00, 0x01, 0x2c,             // [85..89] DNS+39..43: TTL = 300s
    0x00, 0x04,                         // [89..91] DNS+43..45: RDLENGTH = 4
    0x5d, 0xb8, 0xd8, 0x22,             // [91..95] DNS+45..49: RDATA = 93.184.216.34
];
// Expected: vlan_id=100, has_vlan=true, proto=17, src_port=53, dst_port=54322,
// payload_len=49, dns_id=0x1234, qr=true, rcode=0, qname="www.example.com", answer_name="www.example.com".
```

---

### Test Vector 3: Truncated & Malformed / Adversarial Edge Cases (3 Sub-Vectors)

#### Vector 3A — Snaplen-Truncated TCP Segment (`62` bytes captured of `1514`-byte wire frame)

Proves the parser handles `caplen < wire_len` without panicking, skips L4 checksum validation when truncated, and records **true wire `payload_len = 1460`** (`1500 - 20 - 20`), NOT `62 - 54 = 8`!

```rust
/// Snaplen-truncated TCP ACK segment: caplen=62, IPv4 Total Length=1500 (wire_len=1514).
pub const VEC_TRUNCATED_TCP_DATA: [u8; 62] = [
    // [0..14] Ethernet II (14B)
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00,
    // [14..34] IPv4 Header (20B): TotalLen=1500 (0x05dc), ID=1, DF, TTL=64, Proto=6
    0x45, 0x00, 0x05, 0xdc,
    0x00, 0x01, 0x40, 0x00,
    0x40, 0x06, 0x3d, 0x34,             // Checksum = 0x3d34 (verified)
    0xc0, 0xa8, 0x01, 0x64,
    0x5d, 0xb8, 0xd8, 0x22,
    // [34..54] TCP Header (20B, DataOff=5, ACK=0x10)
    0xd4, 0x31, 0x01, 0xbb,             // 54321 -> 443
    0x00, 0x00, 0x00, 0x01,             // Seq = 1
    0x00, 0x00, 0x00, 0x65,             // Ack = 101
    0x50, 0x10, 0xfa, 0xf0,             // DataOff=5 (20B), Flags=ACK, Win=64240
    0xaa, 0xbb, 0x00, 0x00,             // Unverified checksum (truncated payload)
    // [54..62] First 8 bytes of HTTP/TLS payload (remaining 1452B clipped by snaplen)
    0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54, // "GET / HT"
];
// Expected: Ok(meta) with IS_TRUNCATED=true, cap_len=62, payload_len=1460 (wire!), tcp_flags=0x10.
```

#### Vector 3B — Adversarial TCP Option `len=0` Infinite-Loop Trap (`58` bytes)

Valid L2 + IPv4 + TCP checksums, but TCP option `[1]` is `Kind=2 (MSS), Len=0`. A naive `while i < opts.len() { let len = opts[i+1]; i += len; }` hangs forever!

```rust
/// Malformed TCP option with Kind=2, Length=0 (infinite-loop trap). Total = 58 bytes.
pub const VEC_MALFORMED_TCP_OPT_ZERO_LEN: [u8; 58] = [
    // [0..14] Ethernet II
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00,
    // [14..34] IPv4 (20B): TotalLen=44 (0x002c), Checksum=0x269f (verified)
    0x45, 0x00, 0x00, 0x2c,
    0x1c, 0x46, 0x40, 0x00,
    0x40, 0x06, 0x26, 0x9f,
    0xc0, 0xa8, 0x01, 0x64,
    0x5d, 0xb8, 0xd8, 0x22,
    // [34..58] TCP (24B = 20B fixed + 4B options; DataOff=6 -> 0x60)
    0xd4, 0x31, 0x01, 0xbb,
    0x11, 0x22, 0x33, 0x44,
    0x00, 0x00, 0x00, 0x00,
    0x60, 0x02, 0xfa, 0xf0,
    0x91, 0xb1, 0x00, 0x00,             // Checksum = 0x91b1 (verified)
    // [54..58] Options (4B): NOP (01), MSS (02) with INVALID Length = 00!
    0x01, 0x02, 0x00, 0x00,
];
// Expected: Err(ParseError::MalformedTcpOption) (must terminate in O(1), never hang!).
```

#### Vector 3C — Adversarial DNS Self-Referential Compression Pointer Loop (`56` bytes)

Valid L2 + IPv4 + UDP checksums (`0x4685` and `0xb981`), containing a DNS query whose `QNAME` at DNS offset `12` is `c0 0c` (pointing directly to offset `12` — itself!).

```rust
/// Adversarial DNS self-referential pointer loop (0xC00C at DNS offset 12). Total = 56 bytes.
pub const VEC_MALFORMED_DNS_SELF_LOOP: [u8; 56] = [
    // [0..14] Ethernet II
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00,
    // [14..34] IPv4 (20B): TotalLen=42 (0x002a), Proto=17, Checksum=0x4685 (verified)
    0x45, 0x00, 0x00, 0x2a,
    0x22, 0x22, 0x40, 0x00,
    0x40, 0x11, 0x46, 0x85,
    0xc0, 0xa8, 0x01, 0x64,             // 192.168.1.100
    0x08, 0x08, 0x08, 0x08,             // 8.8.8.8
    // [34..42] UDP (8B): 54323 -> 53, Len=22 (0x0016), Checksum=0xb981 (verified)
    0xd4, 0x33, 0x00, 0x35,
    0x00, 0x16, 0xb9, 0x81,
    // [42..56] DNS (14B; DNS offset 0 starts at frame byte 42)
    0xde, 0xad, 0x01, 0x00,             // ID=0xdead, QR=0, RD=1
    0x00, 0x01, 0x00, 0x00,             // QDCOUNT=1, ANCOUNT=0
    0x00, 0x00, 0x00, 0x00,             // NSCOUNT=0, ARCOUNT=0
    0xc0, 0x0c,                         // DNS+12: Pointer to DNS+12 -> SELF LOOP!
];
// Expected: Err(ParseError::DnsPointerLoop) (must never hang or stack overflow!).
```

---

## Section K — Golden Testing (`tshark`), Property Testing, & Fuzzing Checklist

**RECOMMENDATION (`HIGH`):** Before moving to `nc-flow` or `nc-store`:
1. **Golden Differential Test vs `tshark` (`about.md` §10 & §20):**
   - Run `tshark -r testdata/sample.pcap -T fields -e frame.number -e frame.len -e vlan.id -e ip.src -e ip.dst -e ip.ttl -e ip.proto -e ip.frag_offset -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw -e tcp.flags -e tcp.window_size_value -e udp.srcport -e udp.dstport -e dns.qry.name -e dns.flags.rcode`.
   - **Gotcha to handle in test harness:** When `tshark` sees `udp.length == 8` vs padded Ethernet frames or `LINUX_SLL2` captures, verify how `tshark` reports `frame.len` vs `ip.len` and remember `tshark` reassembles fragmented IPv4/TCP DNS by default unless `-o ip.defragment:FALSE -o tcp.desegment_tcp_streams:FALSE` is passed!
2. **`proptest` Invariants:**
   - Arbitrary `&[u8]` (0..2048 bytes) with arbitrary `LinkType`: **must never panic**, must terminate in bounded time.
   - Mutation round-trip: start from Vector 1 & Vector 2, flip random bytes or truncate to `0..=vec.len()`, assert zero panics and expected error vs truncation transitions.
3. **`cargo-fuzz` (`libFuzzer`):**
   - Fuzz entry point calling `parse_packet(LinkType::Ethernet, data)` AND `parse_packet(LinkType::LinuxSll2, data)` AND `parse_dns_message(data)` directly (so DNS compression pointers hit high coverage immediately without needing valid IPv4 headers first!).

---

## Section 5.1 — Verification Matrix (Claim-to-Source Audit)

| Claim / Fact | Epistemic Type | Confidence | Authoritative Source & Section | Date Verified |
|---|---|---|---|---|
| Ethernet II (`>= 0x0600`) vs 802.3 Length (`<= 0x05DC`), 4B FCS typically omitted by `libpcap` | FACT | HIGH | IEEE Std 802.3; tcpdump.org `LINKTYPE_ETHERNET` (`1`) | 2026-12-14 |
| `0x8100` (802.1Q C-Tag) & `0x88A8` (802.1ad S-Tag) 4B tag (`PCP 3b \| DEI 1b \| VID 12b`) | FACT | HIGH | IEEE Std 802.1Q Clause 9.3; IANA IEEE 802 Numbers | 2026-12-14 |
| `tcpdump -i any` emits `LINKTYPE_LINUX_SLL` (113, 16B) or `LINKTYPE_LINUX_SLL2` (276, 20B), not Ethernet II | FACT | HIGH | tcpdump.org linktypes; `about.md` §18 line 717 | 2026-12-14 |
| LLC/SNAP `0xAA 0xAA 0x03` + OUI + EtherType | FACT | HIGH | RFC 1042; IEEE 802.2 | 2026-12-14 |
| IPv4 header layout, `IHL >= 5`, `frag_offset` in 8B units, header checksum | FACT | HIGH | RFC 791 §3.1, §3.2; RFC 1812 §5.2.2; RFC 1122 §3.2.1 | 2026-12-14 |
| IPv4 DSCP (upper 6b), ECN (lower 2b), ID atomic reuse | FACT | HIGH | RFC 2474 §3; RFC 3168 §5; RFC 6864 §4 | 2026-12-14 |
| Tiny / overlapping fragment evasion attacks | FACT | HIGH | RFC 1858 §3; RFC 3128 | 2026-12-14 |
| UDP 8B header, `len >= 8`, `0x0000` omitted checksum in IPv4, `0xFFFF` for computed zero | FACT | HIGH | RFC 768; RFC 1122 §4.1.3.4 | 2026-12-14 |
| TCP RFC 9293 obsoletes RFC 793; header layout, `CWR`/`ECE`, EOL(0)/NOP(1)/MSS(2) | FACT | HIGH | RFC 9293 §1, §3.1, §3.2, §3.7.1 | 2026-12-14 |
| TCP `AE` bit (bit 7 of offset/flags word) replaces historic NS | FACT | HIGH | RFC 9768 (Apr 2026); IANA TCP Header Flags | 2026-12-14 |
| TCP Window Scale (Kind=3, Len=3, max `shift.cnt=14`) & Timestamps (Kind=8, Len=10) | FACT | HIGH | RFC 7323 §2.2, §2.3, §3.2 (obsoletes RFC 1323) | 2026-12-14 |
| TCP SACK-Permitted (Kind=4, Len=2) & SACK (Kind=5, `2 + 8*n`) | FACT | HIGH | RFC 2018 §2, §3 | 2026-12-14 |
| DNS 12B header, Question, RR, 63B/255B limits, `0xC0..0xFF` pointer, UDP vs TCP 2B length prefix | FACT | HIGH | RFC 1035 §§2.3.4, 4.1.1–4.1.4, 4.2.1, 4.2.2; RFC 7766 | 2026-12-14 |
| DNSSEC `AD`/`CD` flags, EDNS0 `OPT` Extended RCODE (`ARCOUNT`), pointer loop defenses | FACT | HIGH | RFC 4035; RFC 6891 §3, §6.1.3; RFC 9267 | 2026-12-14 |
| IPv6 40B header, Extension Header chain, Fragment 8B exception, AH length, mandatory UDP checksum | FACT | HIGH | RFC 8200 §§3, 4, 4.1, 4.5, 4.7, 8.1; RFC 4302; RFC 9098 | 2026-12-14 |
| `snaplen=128` fails max Eth+VLAN+IPv4+TCP (138B) & real DNS/TCP-DNS; `PacketMeta` is 40B padded, lacks DNS/frag/TTL/window/VLAN | FACT | HIGH | Exact arithmetic + `about.md` §§8, 10, 12 | 2026-12-14 |

---

## Section 5.2 — Red-Team Review (Adversarial Self-Critique)

1. **Attack: "If you raise `snaplen` to 256 or 512, won't `libpcap` copy slower or break SPSC cache efficiency?"**
   - *Reality check (`OPINION`, HIGH):* `memcpy` of 256B vs 128B in L1 cache differs by ~2–5 ns on modern x86_64 CPUs, whereas a `libpcap` syscall/packet loop takes hundreds of nanoseconds. More importantly, **no extra disk bytes are written** because `nc-store` persists `PacketMeta`, not raw ring slots. Only ring memory grows from 12 MiB (`128B`) to 20 MiB (`256B`) or 36 MiB (`512B`) at 65,536 slots — negligible on WSL2/Windows 11 hosts.
2. **Attack: "Checking IPv4/TCP/UDP checksums on every packet wastes CPU and drops TX-offloaded packets!"**
   - *Reality check (`FACT`, HIGH):* Verified true! Modern Linux/WSL2 NIC drivers leave TX IPv4/TCP/UDP checksums uncomputed (zero or pseudo-header-only) until hardware TX offload runs, *after* `AF_PACKET` (`tcpdump`/`libpcap`) taps the skb. **Never reject packets on checksum failure by default**; make checksum verification an opt-in diagnostic bit (`--verify-checksums`).
3. **Attack: "What if a DNS query over TCP spans 2 segments, or uses pipelining?"**
   - *Reality check (`FACT`, HIGH):* In NetChronos v1 (stateless packet parser `nc-parse`), TCP stream reassembly does not exist yet! Therefore `nc-parse` can only opportunistically decode TCP/53 DNS if a single segment starts with a valid 2-byte length prefix `len` where `len >= 12 && 2 + len <= tcp_wire_payload_len`. Multi-segment or continuation TCP/53 DNS segments must be ignored for DNS extraction (still parsed normally as TCP!) rather than emitting bogus `MalformedDnsName` errors.
4. **Attack: "What if `QNAME` is 255 bytes and you return a `DnsNameBuf` inside `PacketMeta`?"**
   - *Reality check (`OPINION`, HIGH):* Putting `[u8; 255]` inside `PacketMeta` bloats every non-DNS TCP/UDP row from 48B to ~304B (6x ring/memory overhead!). Instead, keep `PacketMeta` at **48 bytes** with `dns_rcode` + `meta_flags`, and have `parse_packet` optionally populate a separate `Option<DnsSummary>` (e.g., passed `&mut Option<DnsSummary>` by the Writer thread only when `dst_port == 53 || src_port == 53`) so DNS metadata can be logged/stored in a DNS side-stream or flow metadata without penalizing TCP packets!
5. **Attack: "What about WSL2 capture quirks (`D:\wsl`)?"**
   - *Reality check (`OPINION`, MEDIUM):* WSL2 virtual adapters (`eth0` in NAT or mirrored mode) use `LINKTYPE_ETHERNET` (`1`), **but** capturing `-i any` uses `LINKTYPE_LINUX_SLL2` (`276`), and WSL2 NAT/checksum offload frequently marks outbound checksums invalid. Handling both DLT 1 and DLT 113/276 plus non-dropping checksums prevents Day-1 friction.

---

## Section 5.3 — Architecture Decision Records (ADRs)

### ADR-D03-01: Raise Default `snaplen` from `128` to `256` (or `512`) and Dispatch on `LinkType`
- **Status:** Proposed (`RECOMMENDATION`, Confidence: `HIGH`)
- **Context:** `about.md` §8 picks `snaplen=128`, yet `Eth(14) + VLAN(4) + IPv4(60) + TCP(60) = 138B`, and DNS queries/responses with realistic `QNAME`s, EDNS0 `OPT`, or TCP/53 framing exceed `128B`. Also `about.md` §18 `tcpdump -i any` emits `LINUX_SLL` (113) or `LINUX_SLL2` (276), not Ethernet II (1).
- **Decision:** Default `snaplen` to **`256` bytes** (minimum safe v1) or **`512` bytes** (recommended if full RFC 1035 UDP DNS responses & future TLS SNI are desired; +24 MiB ring RAM at 65k slots, 0B extra disk). Support `LinkType::{Ethernet, LinuxSll, LinuxSll2}` in `nc-parse`.
- **Consequences:** Eliminates silent truncation of DNS queries/TCP-options-heavy packets and prevents 100% failure on `tcpdump -i any` captures.

### ADR-D03-02: Evolve `PacketMeta` to 48 Bytes with Wire-Length `payload_len`, `meta_flags`, `vlan_id`, `ttl`, `window`, and `dns_rcode`
- **Status:** Proposed (`RECOMMENDATION`, Confidence: `HIGH`)
- **Context:** `about.md`'s 36B (`40B` padded) `PacketMeta` drops required v1 fields (`ttl`, `window`, `vlan_id`, fragment flag, TCP `AE`, `dns_rcode`) and blurs captured vs wire payload length.
- **Decision:** Adopt the explicit 48-byte `#[repr(C)]` `PacketMeta` from Section G.2, enforcing **`payload_len = wire L4 payload length`** (`ip.total_len - ip_hdr - l4_hdr`), tracking `cap_len` separately, and returning `Option<DnsMeta>` out-of-band for port 53 traffic.
- **Consequences:** Fixes `nc-flow` `seq + payload_len` corruption on truncated packets, stops fragment flow collisions, and keeps non-DNS rows compact.

### ADR-D03-03: Tolerant Checksum & Fragment Policy + Strict Bounds & Loop Guards
- **Status:** Proposed (`RECOMMENDATION`, Confidence: `HIGH`)
- **Context:** Real captures exhibit NIC TX checksum offloading (`0x0000`/stale checksums) and IPv4 fragmentation, while hostile inputs exploit `ihl=0`, TCP option `len=0`, and DNS pointer loops.
- **Decision:**
  1. Never drop packets for invalid L3/L4 checksums by default (optional `BAD_CKSUM` flag only; respect IPv4 UDP `0x0000` per RFC 768).
  2. Mark non-first IPv4 fragments (`frag_offset != 0`) with `IS_FRAGMENT` and skip L4 parsing cleanly (`Ok`, not `Err`).
  3. Enforce `ihl >= 5`, `data_offset >= 5`, `udp_len >= 8`, TCP option `len >= 2`, VLAN depth `<= 4`, and RFC 9267 backward-only DNS pointers (`12 <= target < cur_pos`, max 16 jumps, max 255B name).
- **Consequences:** Zero panics and O(1)-bounded work on arbitrary fuzzed bytes while preserving real capture compatibility.

### ADR-D03-04: Modernize TCP Flag & Option Semantics to `RFC 9293` / `RFC 9768` / `RFC 7323` / `RFC 2018`
- **Status:** Proposed (`RECOMMENDATION`, Confidence: `HIGH`)
- **Context:** `about.md` references legacy RFC 793 framing implicitly and omits `AE` (RFC 9768), `WSopt` max shift clamping (`14`), and SACK option parsing.
- **Decision:** Implement TCP parsing against **RFC 9293**, capturing `CWR`/`ECE` in `tcp_flags` and `AE` in `meta_flags`, extracting `WSopt` (`shift.cnt.min(14)` per RFC 7323 §2.3) on `SYN`, and validating `MSS`/`SACK`/`TSopt` lengths without panicking on unknown options.
- **Consequences:** Accurate L4 telemetry on modern Linux/WSL2 ECN/AccECN and window-scaled traffic.
