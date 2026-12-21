# NetChronos Build Log

Chronological engineering log (max 3 lines per session: what works end-to-end, uphill/downhill, first task next).

---

- **2026-12-18 (Day 1+2):** End-to-end `netchronos replay <file.pcap>` works across pure-Rust LE/BE/us/ns `.pcap` -> `nc-parse` (Eth/VLAN/SLL/SLL2/Null/Raw/IPv4/TCP/UDP -> 48B `PacketMeta`) with all fmt/clippy/unit/proptest/replay checks green on WSL2 + Windows MSVC. **Downhill:** pure-Rust parser & workspace wiring; **Uphill/Blocker:** `clang`, `libpcap-dev`, and `tshark` still need interactive `sudo apt` in WSL2 (`sch_netem` is present as module in 6.6.87.2). **First task next (Day 3):** add cycle-proof DNS header/QNAME parser in `nc-parse`, `proptest` DNS invariants, and `fuzz/fuzz_parse` in WSL2.
- **2026-12-21 (Day 3):** Cycle-proof UDP/53 DNS parser (`[u64; 8]` bitmap, `MAX_JUMPS=16`, `DnsMeta` out-param), `tshark 3.6.2` golden `.tsv` tests, and 3 `cargo-fuzz` targets (~329.2M runs total over 10 min, 0 crashes) are green on WSL2 + Windows. **Downhill:** `#![forbid(unsafe_code)]` DNS/golden verification; **Uphill:** `etherparse 0.21` `LaxSlicedPacket` types and Windows PowerShell CRLF piping to WSL2. **First task next (Day 4):** implement lock-free SPSC `nc-ring` with `DropTracker` and 100M stress test.
