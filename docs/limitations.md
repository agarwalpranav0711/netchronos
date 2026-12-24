# NetChronos Known Limitations (v0.1.0 / Week 2)

1. **Header-Only Persistence (No Payload / No Options on Disk):**
   - By design (`ADR-LEG-01`, `ADR-PRS-02`), NetChronos parses at most `240 B` (`PacketSlot` snaplen) in memory and persists only structured header metadata (`PacketMeta` columns). L7 payloads and raw TCP option bytes are discarded prior to disk storage.

2. **Synthetic `.pcap` Export (`/api/v1/export.pcap`):**
   - Because raw packet bytes are not persisted, `/api/v1/export.pcap` emits a **synthetic header-only reconstruction**: classic little-endian libpcap (`LINKTYPE_ETHERNET = 1`), zeroed MAC addresses, optional 802.1Q VLAN tag (`vlan_id`), minimal 20-byte IPv4 header (preserving `ttl`, `DF`, `MF`, `proto`, `src_ip`, `dst_ip`), minimal 20-byte TCP (`data_offset = 5`, no TCP options) or 8-byte UDP header, zeroed L3/L4 checksums, and original wire length preserved via `orig_len = wire_len` (`incl_len = headers only`).
   - It is **not** a bit-exact wire capture; Wireshark will show synthetic zeroed checksums and missing payload/TCP options.
   - Exports are bounded to `500,000` packets or `128 MiB` (`X-NC-Truncated: true` when hit).

3. **v1 Scope Boundaries:**
   - **Offline Replay Only (Days 1–14):** Live capture (`--features live-capture`) and incident detectors (`/api/v1/incidents`) arrive in Week 3.
   - **Protocols:** Ethernet II, 802.1Q/QinQ (max 2 VLAN tags), Linux SLL/SLL2, Null/Loopback, Raw IPv4, IPv4, TCP, UDP, DNS QNAME/RCODE only. IPv6 frames are cleanly counted under `IgnoredProto::Ipv6`.
   - **Single-Vantage TCP Inference:** Without sender+receiver vantage points, NetChronos reports capture-point behavioral classifications (`RETX`, `FAST_RETX`, `SPURIOUS`, `OOO`, `DUP_ACK`, `KEEPALIVE`, `CAPTURE_GAP`) aligned with `tshark` 3.6.2 semantics (with mutually exclusive per-packet derived flags mapped to hierarchical `tshark` counters per `ADR-FLOW-03`).

4. **WSL2 Benchmark Cache Caveat:**
   - On Windows + WSL2, dropping Linux page caches clears only the guest kernel cache (`Guest-Cold / Host-Warm`), never the Windows host NT standby cache, unless measured after a full VM + host cache flush (`ADR-VAL-01`).

