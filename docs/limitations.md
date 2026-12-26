# NetChronos Known Limitations (`v0.1.0` Feature Freeze)

Every boundary below is intentional or verified behavior in `v0.1.0`. Related follow-ups are tracked in [PARKING_LOT.md](../PARKING_LOT.md).

1. **Replay-First, Single-Process Architecture (`live-capture` is `EXPERIMENTAL / UNVERIFIED`):**
   - Default builds (`cargo build --release`) compile with zero `libpcap` dependency and focus on offline `.pcap` replay and in-process synthetic `demo` mode.
   - Optional `--features live-capture` (`pcap 2.5` on `lo`/`veth*`, refusing physical/wireless NICs) compiles cleanly and passes unit interface-guard checks (`live_interface_guard`), **but real privileged `setcap` / `veth` / `tc netem` kernel-drop capture tests require `sudo` and remain UNVERIFIED** on real sockets. Multi-host distributed collectors do not exist in `v0.1.0`.

2. **Header-Only Persistence (`240 B` Snaplen) & Synthetic `/api/v1/export.pcap`:**
   - NetChronos copies at most `240 B` (`PacketSlot` snaplen) in the capture ring and persists **only structured header columns** (`PacketMeta`, 18 columns in `.nchr` v1). L7 payloads and raw TCP option bytes are discarded prior to disk storage.
   - Consequently, `/api/v1/export.pcap` emits a **synthetic header-only reconstruction** (little-endian `LINKTYPE_ETHERNET = 1`, zeroed MACs, optional 802.1Q VLAN tag, minimal 20B IPv4 + minimal 20B TCP / 8B UDP headers, zeroed L3/L4 checksums, `orig_len = wire_len`, `incl_len = headers only`). Wireshark will flag synthetic zeroed checksums and missing payloads/TCP options. Exports cap at `500,000` packets or `128 MiB` (`X-NC-Truncated: true`).

3. **Microsecond Software Timestamps (Monotonic-Clamped at Ingest):**
   - Both `.pcap` replay and experimental live capture store `u64` microsecond timestamps, monotonic-clamped (`ts = raw.max(prev)`) while counting backward jumps in `clock_clamped`. Sub-microsecond hardware NIC timestamping (`SO_TIMESTAMPING` / PHC) is not implemented; backward jumps collapse packet `delta_t` to `0 µs`, which can force subsequent out-of-window packets into the `< 3 ms` `OutOfOrder` branch.

4. **IPv4-Only, Non-First Fragments Unparsed & Heuristic Incident Markers:**
   - `nc-parse` handles Ethernet II, up to 2 VLAN tags (`0x8100`/`0x88A8`), Linux `SLL`/`SLL2`, Loopback `Null`, Raw IPv4, IPv4, TCP, UDP, and UDP/53 DNS QNAME/RCODE. IPv6 (`IgnoredProto::Ipv6`), ARP, ICMP, QUIC/TLS payloads, and non-first IP fragments (`NON_FIRST_FRAG`) are counted or skipped safely without L4/L7 parsing.
   - `nc-engine::detect` emits **statistical header-only heuristic markers** (`SynFlood`, `RstStorm`, `RetransmitSpike`, `Microburst`, `CaptureDrop`), never definitive attack attribution. `RttTailSpike` and `PortScan` remain deferred (`v0.2`).

5. **Bounded `FlowTable` Eviction & Writer Spill Under High-Cardinality Floods:**
   - `FlowTable` caps in-RAM entries at `MAX_FLOWS = 262,144` (`FlowHot` = `128 B` + `FlowCold`), evicting half-open/SYN-only flows first and spilling `112 B` `FlowSummary` records to `<store>.nflw`. Under massive spoofed floods (`> 262k` simultaneous 5-tuples), older half-open state is evicted (counted in `flow_evictions`) rather than growing RAM unboundedly.
   - Raw packet columns live in positional `.nchr` blocks (`128 MiB` LRU cache, no `mmap`), while `.nagg`, `.nflw`, and `.ninc` summaries load into the snapshot (`~20–26 MiB` `RssAnon` measured at `100k–2.1M` packets, bounded by segment retention `--max-disk-bytes` / `--max-age`).

6. **Single-Vantage TCP Inference, Midstream Capture & NIC Offload Limits:**
   - TCP classifications match `tshark 3.6.2` single-vantage rules (`tshark_flow_analysis_matches_golden_flags`), **not** multi-point correlation. Midstream captures that miss the 3-way handshake lose `WSopt` scaling and `iRTT` (falling back to a `3 ms` OOO threshold); one-way taps switch `SynFlood` to `unidirectional_degraded` mode.
   - Host `TSO`/`GSO`/`GRO` offloads create super-packets (`> 1514 B`; handled via `BIG TCP` fallback when `ip_total_len == 0`) that coalesce loss/retransmit boundaries unless offloaded in the capture lab (`ethtool -K ... off`).

7. **Compression & Scan Floors on High-Entropy Floods (No Inverted IP Index Yet):**
   - Block dictionaries abort to `Raw` at distinct key `4097` and selective `lz4_flex` skips incompressible columns (`>= 98%` of input), so randomized `src_ip`/`src_port`/`seq` floods floor at `14.02 B/pkt`.
   - Selective queries prune blocks using `[ts_min, ts_max]` monotonic envelopes + bitmask summaries (`tcp_flag_summary`, `proto_summary`, `derived_summary`), then decode filtered columns with late materialization; per-block IP Split-Block Bloom Filters and `RoaringBitmap` port indexes are deferred to `v0.2`, so rare-IP needle queries inside matching time ranges still scan one column per candidate block.

8. **Platform & Cache Semantics (WSL2 Double-Cache & Windows File Locks):**
   - Inside WSL2, Linux `drop_caches` only flushes guest page cache (`Guest-Cold / Host-Warm`), not Windows NT standby RAM unless the VM restarts.
   - On Windows, evicting an old `.nchr` segment during retention while an active query holds an `Arc<SegmentReader>` defers file deletion until handles drop (`POSIX` unlinks immediately).
