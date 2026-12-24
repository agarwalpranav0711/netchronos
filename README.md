# NetChronos

A single-binary, header-only network flight recorder in Rust with a scrubbable browser timeline UI.

## v0.1.0 Scope
- Pure-Rust `.pcap` replay (plus feature-gated `libpcap` live capture on Linux/WSL2)
- Lock-free SPSC ring buffer (`nc-ring`, verified with `loom` + `Miri`)
- Zero-copy `#[forbid(unsafe_code)]` parser (`nc-parse`) for Ethernet II, 802.1Q VLAN, IPv4, TCP, UDP, and basic DNS
- Flow analysis (`nc-flow`), PAX columnar `.nchr` store (`nc-store`), sparse `1 ms–10 s` rollups, heuristic incident markers, `axum` binary API, and Canvas2D timeline UI

## Legal, Privacy & Responsible Use
- Capture and fault-injection scripts are strictly for traffic you own or isolated local lab interfaces (`lo` / `veth` / `ip netns` with RFC 5737 / `127.0.0.0/8` addresses).
- Do not run promiscuous capture or packet generators on shared university, corporate, or ISP networks.
- Demo incident captures are synthetically generated; header-only persistence excludes L7 payloads and TCP option bytes by default.
- **`/api/v1/export.pcap` is a synthetic header-only reconstruction** (zeroed MACs, zeroed L3/L4 checksums, `orig_len = wire_len`, `incl_len = headers only`), **not** a bit-exact wire capture. See [docs/limitations.md](docs/limitations.md).

