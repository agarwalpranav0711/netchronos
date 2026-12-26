# Security Policy

## Deployment & Threat Model

NetChronos is a **local CLI and loopback browser tool** designed for offline `.pcap` replay and isolated lab analysis:

- **Loopback-only HTTP server:** `netchronos demo`, `serve`, and `record` bind strictly to `127.0.0.1` (never `0.0.0.0`). Middleware rejects unexpected `Host` headers (`421 Misdirected Request`) and cross-origin `Origin` headers (`403 Forbidden`) to defend against DNS rebinding and cross-site request smuggling.
- **Untrusted packet & store parsing:** `nc-parse` enforces `#![forbid(unsafe_code)]`, forbids panicking slice indexing (`clippy::indexing_slicing`, `clippy::unwrap_used`, `clippy::panic`), and is fuzzed against malformed `.pcap` packets (`fuzz_parse_packet`, `fuzz_parse_dns`, differential-tested against `etherparse`). Binary store readers (`.nchr`, `.nagg`, `.nflw`, `.pcap`) validate CRC32C checksums and header size caps before allocating (`fuzz_decode_nchr`, `fuzz_pcap_reader`, `fuzz_nagg_reader`, `fuzz_nflw_reader`).
- **Headers only & IP anonymization:** NetChronos discards L7 payloads before persistence (`240 B` `PacketSlot` snaplen) and supports `--anonymize prefix` (bijective prefix-preserving Crypto-PAn) and `--anonymize unlink` (ephemeral keyed Feistel permutation, zeroized on drop).
- **Lab live-capture limits:** Optional `--features live-capture` is marked `EXPERIMENTAL / UNVERIFIED` and refuses physical or wireless interfaces by default (`lo` / `veth*` only).

## Out of Scope

- Exposed public-internet HTTP deployments (NetChronos has no authentication or TLS layer; place behind an explicit authenticated tunnel if remote access is ever required).
- Subverting host permissions or capturing traffic on shared/campus/ISP links without written authorization.

## Reporting a Vulnerability

Please report suspected parser panics, OOMs on untrusted `.pcap`/`.nchr` files, SPSC ring soundness bugs, or HTTP CSRF/rebinding bypasses privately via **GitHub Security Advisories** on `https://github.com/agarwalpranav0711/netchronos` or by contacting maintainer **Pranav Agarwal (`agarwalpranav0711`)** before opening a public issue.

Include:
1. NetChronos commit/version (`netchronos --version`) and OS/architecture.
2. Minimal synthetic reproduction input (never upload unanonymized real captures).
3. Observed panic, sanitizer trace (`Miri` / AddressSanitizer), or HTTP response.

