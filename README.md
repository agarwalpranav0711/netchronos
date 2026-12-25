# NetChronos

A single-binary, header-only network flight recorder in Rust with a compressed columnar store (`.nchr`), stateful incident markers, and an interactive Canvas2D timeline UI.

## Quick Start (Replay Mode — No Root Needed)

```bash
# 1. Build UI bundle
cd web && npm ci && npm run build && cd ..

# 2. Generate synthetic incident showcase capture (RFC 5737 IPs, ~11 MiB)
python3 scripts/gen_incident_pcap.py

# 3. Ingest & serve locally on http://127.0.0.1:7420 (use --anonymize prefix|unlink optionally)
cargo run --release -p nc-app -- serve --pcap benchdata/incident_demo.pcap --ui-dir web/dist
```

CLI batch tools:
- `netchronos replay <file.pcap>` — parse-only diagnostic counts (`parsed` / `ignored` / `truncated` / `malformed`)
- `netchronos bench-ingest <file.pcap> [--runs 5]` — median/min/max throughput + `/proc/self/smaps_rollup` RSS

## Isolated Live-Capture Lab (Linux / WSL2 Only, Optional `live-capture` Feature)

Requires `libpcap-dev` and explicit privilege grant on an isolated `lo` or `veth` interface (physical/wireless NICs are refused):

```bash
# Create isolated nc_gen <-> nc_srv veth namespaces (192.0.2.0/30, no default route)
sudo bash scripts/lab/setup_veth_lab.sh

# Build with live-capture feature enabled and grant least privilege to the binary
cargo build --release -p nc-app --features live-capture
sudo setcap cap_net_raw=eip target/release/netchronos

# Record on virtual interface only (example inside nc_srv or on loopback `lo`)
./target/release/netchronos record --iface lo --anonymize prefix --max-disk-bytes 2147483648 --max-age 86400
```

Lookback/lab safety tests run without root: `python3 scripts/lab/test_interlocks.py -v` and `python3 scripts/lab/lab_proxy.py --self-test`.

## Verification, Architecture Docs & Limitations
- Storage layout: [docs/storage-format.md](docs/storage-format.md)
- Heuristic detectors (`S1..S9` false-positive & recall): [docs/detectors.md](docs/detectors.md)
- Benchmarks & microbenches (`Criterion 0.8`, `dhat`, `bench-ingest`): [docs/benchmarks.md](docs/benchmarks.md)
- Honest limitations (`microsecond software timestamps`, header-only synthetic `/export.pcap`, `live-capture` scope): [docs/limitations.md](docs/limitations.md)
