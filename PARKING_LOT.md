# NetChronos Parking Lot (`v0.2+` Roadmap)

Ideas and deferred items frozen out of `v0.1.0` so shipped invariants stay sharp and honest:

## Deferred Items (Post-`v0.1.0`)
1. **Verified `live-capture` / `TPACKET_V3` / `AF_XDP` Pipeline:** Privileged `veth`/`netns`/`setcap` CI & `hdrhistogram` open-loop knee benchmarks (currently marked `EXPERIMENTAL / UNVERIFIED`).
2. **Segment-Level `RoaringBitmap` + Split-Block Bloom Filter (`.nchr.flt`):** Sub-block IP/port skipping for needle-in-a-haystack queries without decoding candidate block columns (`v1.5`).
3. **Additional Heuristic Incident Markers:** `RttTailSpike` (`DDSketch` p99 tail drift) and `PortScan` (distinct `(dst_ip, dst_port)` fan-out), deferred on the Week-3 cut ladder.
4. **Protocol Extensions:** IPv6 (`RFC 8200`), ICMP deep parsing, and optional TLS `ClientHello` SNI/JA3 metadata (headers-only safe metadata).
5. **TCP Option & Midstream Accuracy Improvements:** Optional compact TCP option flags / SACK block summaries in `.nchr` v2 and explicit offload diagnostics.
6. **Hardware Timestamping & Sub-Microsecond Support:** Linux `SO_TIMESTAMPING` / PHC ingest path (beyond software microsecond timestamps).
7. **WebGPU `WGSL` 2D Port/RTT Heatmap & Streaming WebSocket Tail:** Interactive live tail push and GPU-accelerated density heatmaps (Canvas2D stays primary in `v0.1.0`).
8. **Multi-Host Collector / Sharded Index Topology:** Aggregating `.nchr` segments across multiple hosts or interfaces.
