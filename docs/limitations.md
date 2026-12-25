# NetChronos Known Limitations (v0.1.0 Feature Freeze)

1. **Header-Only Persistence (No Payload / No Options on Disk):**
   - By design (`ADR-LEG-01`, `ADR-PRS-02`), NetChronos copies at most `240 B` (`PacketSlot` snaplen) in memory and persists only structured header metadata (`PacketMeta` columns). L7 payloads and raw TCP option bytes are discarded prior to disk storage.

2. **Microsecond-Resolution Software Timestamps:**
   - Both `.pcap` replay and feature-gated live capture record microsecond-precision timestamps (`u64` microseconds, monotonic-clamped at ingest). Sub-microsecond hardware NIC timestamping (`SO_TIMESTAMPING` / PHC) is not implemented.

3. **Synthetic `.pcap` Export (`/api/v1/export.pcap`):**
   - Because raw packet bytes are not persisted, `/api/v1/export.pcap` emits a **synthetic header-only reconstruction**: classic little-endian libpcap (`LINKTYPE_ETHERNET = 1`), zeroed MAC addresses, optional 802.1Q VLAN tag (`vlan_id`), minimal 20-byte IPv4 header (preserving `ttl`, `DF`, `MF`, `proto`, `src_ip`, `dst_ip`), minimal 20-byte TCP (`data_offset = 5`, no TCP options) or 8-byte UDP header, zeroed L3/L4 checksums, and original wire length preserved via `orig_len = wire_len` (`incl_len = headers only`).
   - It is **not** a bit-exact wire capture; Wireshark will show synthetic zeroed checksums and missing payloads/TCP options.
   - Exports are hard-capped at `500,000` packets or `128 MiB` (`X-NC-Truncated: true` when hit).

4. **Heuristic Detectors, Not Attack Attribution:**
   - `nc-engine::detect` reports statistical header-only heuristic markers (`SynFlood`, `RstStorm`, `RetransmitSpike`, `Microburst`, `CaptureDrop`). See [docs/detectors.md](docs/detectors.md). `RttTailSpike` and `PortScan` remain deferred (`PARKING_LOT.md`).

5. **Scope & Platform Boundaries:**
   - **Replay-First + Lab Live Capture:** Default builds (`cargo build` / Windows CI) have zero `libpcap` dependency (`live-capture` feature off). On Linux/WSL2 with `--features live-capture`, `netchronos record --iface <lo|veth*>` explicitly refuses physical/wireless NICs and requires explicit operator privilege (`CAP_NET_RAW`).
   - **Protocols:** Ethernet II, 802.1Q/QinQ (max 2 VLAN tags), Linux SLL/SLL2, Null/Loopback, Raw IPv4, IPv4, TCP, UDP, DNS QNAME/RCODE only. IPv6 frames are cleanly counted under `IgnoredProto::Ipv6`.
   - **Single-Vantage TCP Inference:** Classifications match `tshark 3.6.2` header rules from one capture point; asymmetric routing is surfaced as `seen_dirs != 3` / `unidirectional_degraded`.
   - **WSL2 Double-Cache & Windows Deletion Semantics:** Dropping guest Linux caches only measures `Guest-Cold / Host-Warm` (not true cold NVMe). On Windows, open `Arc<SegmentReader>` handles during retention eviction defer file deletion until handles drop.
