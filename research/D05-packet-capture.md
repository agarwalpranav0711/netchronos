# Domain 5 Research: Packet Capture Mechanisms, OS Internals, Link-Layer Pitfalls, and Rust Capture Path

- **Date:** 2026-12-14
- **Project:** NetChronos (Network Flight Recorder)
- **Domain:** D05 — Packet Capture Layer (`nc-capture`), OS Kernel Interfaces, Link-Layer Handling, Crate Audit, and Local Traffic Generation
- **Builder Environment (Verified 2026-12-14):**
  - **Host OS:** Windows 11 Home (`10.0.26300`) — Npcap and `tshark` are **not** installed on the Windows host.
  - **WSL2:** `Ubuntu-22.04` (`D:\wsl\ext4.vhdx` present; ships `libpcap1` `1.10.1` packaged as `libpcap0.8`).
  - **Toolchain:** Rust `1.97.1` installed on `D:\DEV Tools\Rust`.
- **Epistemic Discipline:** Every claim below separates **FACT** (verified against `about.md`, documentation, source trees, or crates.io/docs.rs as of 2026-12-14), **OPINION** (engineering judgment/tradeoff interpretation), and **RECOMMENDATION** (actionable path for NetChronos), tagged with confidence `[HIGH]`, `[MEDIUM]`, or `[LOW]`.

---

## Section A: Packet Capture Mechanism Taxonomy & Comparison

**[FACT][HIGH]** Packet capture on commodity OSes sits across a spectrum from portable kernel-socket wrappers (`libpcap`) to full kernel-bypass poll-mode drivers (`DPDK`, `netmap`) and eBPF in-kernel taps (`AF_XDP`, `tc`/`XDP` + `BPF_MAP_TYPE_RINGBUF`). Each mechanism trades setup complexity, NIC/OS lock-in, and CPU utilization against achievable packet-per-second (Mpps) throughput and timestamp fidelity.

### A.1 Comprehensive Mechanism Matrix

> *Note on Mpps figures:* **[FACT][MEDIUM]** Achievable Mpps bounds below reflect published commodity x86_64 10G/25G/100G benchmarks (typically 64-byte frames, single core unless noted; `libpcap`/`AF_PACKET` scale poorly across cores without RSS fanout, whereas `AF_XDP`/`DPDK` scale per RX queue). Exact rates depend heavily on NIC model, PCIe generation, CPU cache, and consumer work.

| Mechanism | How It Works (Data Path) | Achievable Rate (Single Core / Multi-Q) | CPU Cost | Timestamp Quality | Setup Complexity | Portability | Permissions |
|---|---|---|---|---|---|---|---|
| **`libpcap`** (`TPACKET_V3`/`V2` Linux, BPF macOS, Npcap Win) | Userspace C library wrapping `AF_PACKET` mmap rings (Linux), `/dev/bpf*` char devices (macOS/BSD), or `wpcap.dll`/NDIS 6 LWF + WFP loopback driver (Windows). | **~0.2–1.5 Mpps** (1–5 Gbps typical depending on packet size & copy overhead). `[MEDIUM]` | **Medium–High** (full kernel `sk_buff` alloc + softirq + copy to userspace slot or ring). | Software (`CLOCK_REALTIME` / QPC, us–ns resolution, ms-scale scheduling jitter); optional NIC PTP via `SO_TIMESTAMPING` on Linux. | **Low** (`libpcap-dev` on Linux; macOS built-in; Npcap + SDK on Windows). | **Highest** (Linux, macOS, BSD, Windows). | Linux: `root` or `CAP_NET_RAW` (+ `CAP_NET_ADMIN` for promisc); macOS: `root` or `ChmodBPF`; Windows: Npcap Admin or non-admin install mode. |
| **Raw `AF_PACKET` (`TPACKET_V3`)** | Direct Linux `socket(AF_PACKET, SOCK_RAW, ...)` + `setsockopt(PACKET_RX_RING)` + `mmap()` variable-sized packet blocks retired by full block or `tp_retire_blk_tov`. | **~0.5–1.5+ Mpps** per socket; multi-core possible via `PACKET_FANOUT_HASH` + RSS queues. `[MEDIUM]` | **Medium–High** (`sk_buff` allocation still occurs in kernel; saves syscall/copy overhead vs `recvfrom()`). | Same Linux `PACKET_TIMESTAMP` / `SO_TIMESTAMPING` options (`SOF_TIMESTAMPING_RX_SOFTWARE` or `RAW_HARDWARE`). | **Medium** (manual `libc` struct layouts, `poll()`/`ppoll()`, endianness & `TPACKET_V3` block walking). | **Linux only** (kernel >= 3.2). | `root` or `CAP_NET_RAW` (+ `CAP_NET_ADMIN` for promisc). |
| **`AF_XDP`** (`XDP_REDIRECT` + `XSK` + `UMEM`) | Driver-level XDP eBPF hook redirects matching RX frames before `sk_buff` allocation into pre-registered `UMEM` rings shared with userspace (`XSK`). Copy/SKB fallback if driver lacks native ZC. | **~5–9+ Mpps/core** in zero-copy driver mode; ~1–2 Mpps in SKB copy mode. `[MEDIUM]` | **Low–Medium** (eliminates `sk_buff` allocation in native ZC mode; optional busy-polling via `SO_PREFER_BUSY_POLL`). | **Depends on NIC/kernel:** classic XDP lacked timestamps; modern kernels (`5.x`/`6.x` XDP hints / `bpf_xdp_metadata_rx_timestamp`) expose nanosecond NIC HW timestamps only on supporting drivers. `[MEDIUM]` | **High** (needs `libxdp`/`libbpf` or `xsk-rs`, custom eBPF XDP redirect program, UMEM ring lifecycle, driver XDP support check). | **Linux only** (kernel >= 4.18; native ZC only on select NIC drivers like `i40e`, `ice`, `mlx5`, `ixgbe` — **not** WSL2 Hyper-V synthetic NICs for ZC). | `root` or `CAP_NET_ADMIN` + `CAP_BPF` + `CAP_NET_RAW` (and `RLIMIT_MEMLOCK` on older kernels). |
| **`PF_RING`** (Vanilla vs ZC) | ntop out-of-tree kernel module (`pf_ring.ko`) optimizing ring copies (Vanilla), or proprietary Zero-Copy (`ZC`) driver bypassing kernel completely. | Vanilla: **~1–3 Mpps**; ZC: **~8–15+ Mpps** (line-rate 10G+ on small frames). `[MEDIUM]` | Vanilla: Medium; ZC: Low–Medium (100% if busy-polling). | Hardware nanosecond timestamps supported on ZC/dedicated capture cards (Intel, Napatech). | **High** (out-of-tree kernel module compilation, driver replacement for ZC, commercial ZC license). | **Linux only**. | `root` / privileged module loading. |
| **`netmap`** | Out-of-tree kernel framework exposing NIC TX/RX rings directly via `mmap()` to userspace; optional `vale` virtual switch and host-stack ring bridging. | **~10–20+ Mpps** (10G/40G line rate on 64B frames). `[MEDIUM]` | **Low** (zero-copy ring slot swap, interrupt or `poll()` driven). | Nanosecond HW timestamps exposed in `netmap_slot->ts` when supported by modified NIC driver. | **High** (requires out-of-tree kernel module + patched NIC drivers; disconnects NIC from normal OS stack unless bridged). | **FreeBSD & Linux** (limited NIC driver matrix). | `root` (device `/dev/netmap`). |
| **`DPDK`** | Full userspace Poll Mode Driver (`PMD`) bound via `vfio-pci`/`uio`; NIC DMA writes straight into userspace hugepage `rte_mempool` rings. | **~10–24+ Mpps/core** (saturates 100G+ multi-core). `[MEDIUM]` | **100% dedicated CPU core(s)** (tight polling loop, zero interrupts). | **Nanosecond HW** (`RTE_ETH_RX_OFFLOAD_TIMESTAMP`) directly in `rte_mbuf` without kernel jitter. | **Very High** (hugepages, IOMMU/`vfio-pci`, **detaches NIC from OS kernel** — breaks normal OS networking on that port). | **Linux/FreeBSD/limited Windows**; physical/SR-IOV NICs (poor fit for laptop Wi-Fi/WSL2). | `root` / IOMMU & hugepage privileges. |
| **eBPF (`tc`/`XDP` + `RingBuf` / `PerfEventArray`)** | In-kernel eBPF program at `XDP` (RX only) or `tc` (RX + TX) copies headers/metadata via `reserve()`/`submit()` into `BPF_MAP_TYPE_RINGBUF` (kernel >= 5.8, globally ordered) or per-CPU `PERF_EVENT_ARRAY`. | **~0.5–3 Mpps** for full packet header copy into ringbuf (bounded by per-event copy and ringbuf contention across CPUs, or higher if filtering/aggregating in-kernel). `[LOW–MEDIUM]` | **Low–Medium** (avoids `libpcap` syscall loop if batched, allows in-kernel filtering/snaplen truncation before copy). | `bpf_ktime_get_ns()` (**monotonic** kernel nanosecond timestamp!) or `bpf_ktime_get_tai_ns()` (`5.18+`); note `XDP` has no `sk_buff` HW tstamp without XDP hints, while `tc` sees `skb->tstamp`. `[HIGH]` | **Medium–High** (requires `clang`/`bpf-linker` + `aya` / `libbpf`, BTF/CO-RE kernel >= 5.8, verifier constraints). | **Linux only** (does not run on macOS/Windows; WSL2 stock kernel often restricts/omits full BTF/eBPF capture ergonomics). | `root` or `CAP_BPF` + `CAP_NET_ADMIN` (+ `CAP_PERFMON`). |

### A.2 Judgment for NetChronos

- **[OPINION][HIGH]** `DPDK`, `netmap`, and `PF_RING ZC` are completely wrong for NetChronos v1: they either require out-of-tree kernel modules, commercial licenses (`PF_RING ZC`), or detaching the physical NIC from the host OS (`DPDK`), and none work on a Windows 11 Home laptop Wi-Fi NIC or inside WSL2's virtualized environment.
- **[OPINION][HIGH]** `AF_XDP` and eBPF `RingBuf` are compelling **post-v1** Linux specializations (indeed `about.md` Section 27 lists eBPF / `AF_PACKET TPACKET_V3` as Stretch Goal #7), particularly because eBPF `bpf_ktime_get_ns()` eliminates wall-clock NTP jumps and `AF_XDP` scales past the ~1 Mpps `libpcap` ceiling. However, both are Linux-only and require heavy kernel/driver setup that violates NetChronos's strict 4-week shipping constraint.
- **[RECOMMENDATION][HIGH]** Use **`libpcap`** (via Rust `pcap` `2.5.0` gated behind an optional feature) for v1 live capture on Linux/WSL2, paired with a **zero-dependency pure-Rust file replay path** (`pcap-file` `3.0.0` + custom classic `.pcap` reader) that runs identically on Windows 11 Home (where Npcap is absent) and Linux/WSL2.

---

## Section B: `libpcap` Architecture & Cross-OS Internals

**[FACT][HIGH]** Calling `Capture::from_device(...).open()` looks uniform across OSes, but `libpcap` delegates to three radically different kernel subsystems:

1. **Linux (`pcap-linux.c`):** Uses `AF_PACKET` (`PF_PACKET`) raw sockets with `PACKET_MMAP` circular memory-mapped rings (`TPACKET_V3` by default on modern kernels, falling back to `TPACKET_V2` or `TPACKET_V1`), reading via `poll()` + walking ring block descriptors without per-packet `recvfrom()` syscalls.
2. **macOS / BSD (`pcap-bpf.c`):** macOS has no `AF_PACKET` capture socket; `libpcap` opens a character device `/dev/bpf0`..`/dev/bpfN`, binds it to an interface via `ioctl(BIOCSETIF)`, configures buffer length (`BIOCSBLEN`), read timeout (`BIOCSRTIMEOUT`), and immediate wakeup (`BIOCIMMEDIATE`).
3. **Windows (`Npcap`, `wpcap.dll` + `Packet.dll`):** Npcap replaces legacy WinPcap using an **NDIS 6 Light-Weight Filter (LWF)** kernel driver (`npcap.sys`) for Ethernet/Wi-Fi adapters and a **Windows Filtering Platform (WFP)** callout driver (`NPF_Loopback`) for localhost traffic. `wpcap.dll` implements the `libpcap` C API atop `Packet.dll`.

### B.1 Critical Configuration Knobs & Traps

#### 1. `snaplen` (`pcap_set_snaplen`)
- **[FACT][HIGH]** `snaplen` caps the maximum bytes copied per frame from kernel to userspace (`caplen = min(wire_len, snaplen)`), while preserving original `wire_len` (`pcap_pkthdr.len`) in packet metadata.
- **[FACT][HIGH]** Inside `pcap-linux.c`, `snaplen` interacts differently with ring versions:
  - Under **`TPACKET_V2`**, each ring slot has a fixed stride `tp_frame_size` sized to accommodate `snaplen` (rounded up to alignment/power-of-two sub-page). Smaller `snaplen` packs significantly more frames into the same `buffer_size`.
  - Under **`TPACKET_V3`**, packets are packed **variably** inside contiguous `tp_block_size` blocks (`tp_next_offset` advances by actual captured frame size + header), so small `snaplen` saves memory bandwidth proportional to actual truncated payload rather than fixed worst-case slot stride.
- **[OPINION][HIGH]** `about.md` Section 8 sets `snaplen = 128` bytes. That is **too small** for NetChronos's own v1 parser requirements: `DLT_LINUX_SLL2` (20B) + 802.1Q VLAN (4B) + IPv4 with options (up to 60B) + TCP with options (up to 60B) = **144 bytes**; and for UDP DNS (`SLL2` 20B + IPv4 20B + UDP 8B + DNS header 12B = 60B overhead), `snaplen = 128` leaves only **68 bytes** for the DNS question name (`QNAME` max 255B) and zero bytes for `ANSWER` RRs. Even standard Ethernet II (14B) + IPv4 max (60B) + TCP max (60B) = **134 bytes** > 128!

#### 2. `buffer_size` (`pcap_set_buffer_size`)
- **[FACT][HIGH]** Must be set on `Capture<Inactive>` **before** `.open()` (`pcap_activate()`). On Linux `pcap-linux.c`, if unspecified, `libpcap` defaults to **2 MiB** (`2 * 1024 * 1024` bytes) for `PACKET_RX_RING`.
- **[FACT][MEDIUM]** Sizing math: With `TPACKET_V3` and `snaplen = 256` (~320B per packed descriptor+header in kernel block), a 2 MiB ring holds only **~6,500 packets**. At a modest 200 kpps burst (e.g., local `iperf3` or `scapy` SYN flood), 2 MiB fills completely in **~32 ms**—meaning any single GC/page-fault/scheduler hiccup > 32 ms causes kernel drops (`ps_drop`). Raising `buffer_size` to **16–32 MiB** buys **250–500 ms** of burst absorption at 200 kpps.

#### 3. `immediate_mode` vs `read_timeout` — **THE `TPACKET_V3` TRAP**
- **[FACT][HIGH]** In `libpcap`'s `pcap-linux.c` (`prepare_tpacket_socket`), **enabling `immediate_mode(true)` (`pcap_set_immediate_mode(p, 1)`) explicitly skips `TPACKET_V3` and forces fallback to `TPACKET_V2`**:
  ```c
  if (handle->opt.immediate)
      ret = 1; /* pretend TPACKET_V3 couldn't be set -> falls back to TPACKET_V2 */
  else
      ret = init_tpacket(handle, TPACKET_V3, "TPACKET_V3");
  ```
  Why? Because `TPACKET_V3` aggregates packets into blocks (`tp_block_size`) and only retires an incomplete block to userspace when `tp_retire_blk_tov` (set directly from `pcap_set_timeout(ms)`, or `UINT_MAX` if timeout is `0`!) expires. Immediate wakeup per packet conflicts with `TPACKET_V3`'s block-batching model.
- **[FACT][HIGH]** On **macOS (`pcap-bpf.c`)**, without `BIOCIMMEDIATE` (`immediate_mode`), `/dev/bpf*` holds packets until the kernel BPF buffer fills or `BIOCSRTIMEOUT` expires; enabling `immediate_mode` sets `BIOCIMMEDIATE` so `read()` returns as soon as a packet arrives.
- **[FACT][HIGH]** On **Windows (`Npcap`)**, `Packet.dll` historically controlled wakeup via `PacketSetMinToCopy` (`mintocopy`, minimum bytes before signaling read event) and `PacketSetReadTimeout`. Modern Npcap maps `pcap_set_immediate_mode(1)` by lowering the minimum-to-copy threshold to `1` byte (bypassing batch wait) and ignoring timeout stalls.
- **[RECOMMENDATION][HIGH]** On Linux, **do NOT enable `immediate_mode(true)`** for a continuous flight recorder like NetChronos! Keep `immediate_mode(false)` so `libpcap` uses **`TPACKET_V3`**, and configure `timeout(25)` (`25 ms`). That guarantees sub-25 ms UI/pipeline freshness during quiet periods while retaining full `TPACKET_V3` block batching during high-pps bursts. Only enable `immediate_mode(true)` on macOS/Windows or in an explicit `--low-latency` diagnostic flag.

#### 4. BPF Kernel Filters (`pcap_compile` + `pcap_setfilter`)
- **[FACT][HIGH]** `pcap_compile()` compiles filter strings (e.g., `tcp or udp`) into classic BPF (cBPF) bytecode tailored to the handle's `datalink()` (`DLT_*`). On Linux, `pcap_setfilter()` attaches this bytecode via `setsockopt(SOL_SOCKET, SO_ATTACH_FILTER)` (JIT-compiled in-kernel to eBPF/native machine code on modern kernels) so unmatched packets are dropped **before** copying into the `PACKET_MMAP` ring. On macOS, `BIOCSETF` runs the filter inside `/dev/bpf*`; on Windows, Npcap's driver runs the filter in kernel space before copying to user buffer.
- **[FACT][HIGH]** **Pitfall with `-i any`:** Because `DLT_LINUX_SLL` / `DLT_LINUX_SLL2` lacks Ethernet MAC headers, Ethernet-specific BPF primitives such as `ether host aa:bb:cc:dd:ee:ff` fail compilation or match nothing on `-i any`.

---

## Section C: Kernel Drop Accounting (`pcap_stats`) & Honest Drop Measurement

**[FACT][HIGH]** `pcap_stats()` populates `struct pcap_stat { u_int ps_recv; u_int ps_drop; u_int ps_ifdrop; }` (mapped to `u32` fields `received`, `dropped`, `if_dropped` in Rust `pcap::Stat`). **Crucially, `man 3 pcap_stats` explicitly warns that `ps_recv` semantics differ fundamentally across OSes**—making naive cross-platform drop percentages misleading!

### C.1 Platform Divergence of `pcap_stats()`

| Field | Linux (`pcap-linux.c` / `AF_PACKET`) | macOS / BSD (`pcap-bpf.c` / `/dev/bpf*`) | Windows (`Npcap` `pcap_stats` & `pcap_stats_ex`) |
|---|---|---|---|
| **`ps_recv`** | Queries `getsockopt(SOL_PACKET, PACKET_STATISTICS)` (`tpacket_stats` / `tpacket_stats_v3`). **Counts ONLY packets that PASSED the BPF filter**; in Linux kernel `af_packet.c`, `tp_packets` typically includes `tp_drops` (packets matched filter, then dropped or queued). `[HIGH]` | Queries `ioctl(BIOCGSTATS)` (`bs_recv`). Counts packets received by the BPF filter descriptor (note: historically varies by BSD variant whether pre- or post-filter; on macOS/FreeBSD BPF, `bs_recv` counts packets seen by BPF tap **before** filter rejection or at filter entry—check `bpf.c` per OS version). `[MEDIUM]` | **Counts ALL packets processed by the Npcap driver on the adapter REGARDLESS of whether they passed the BPF filter!** `[HIGH]` |
| **`ps_drop`** | Maps `tp_drops`: packets that **passed the BPF filter** but were dropped because the kernel `PACKET_MMAP` ring / `sk_rcvbuf` had no room. `[HIGH]` | Maps `bs_drop`: packets dropped by the kernel BPF buffer because userspace did not drain `/dev/bpf*` fast enough. `[HIGH]` | Maps packets that **passed the BPF filter** but were dropped because Npcap's kernel buffer was full. `[HIGH]` |
| **`ps_ifdrop`** | Attempts to read interface/driver RX drops (e.g., `/proc/net/dev` / netlink delta); depends on NIC driver exposing drops. Often `0` on virtual NICs (`veth`, `lo`, WSL2 Hyper-V vNIC). `[MEDIUM]` | Often `0` / unsupported depending on BSD/macOS interface driver. `[MEDIUM]` | Typically hardcoded / reported as `0` because standard Windows NDIS drivers rarely expose hardware RX drops to Npcap. `[HIGH]` |
| **Extra field (`ps_capt`)** | N/A | N/A | Available **only via Npcap `pcap_stats_ex()`**: counts packets that passed the BPF filter **and** successfully reached the userspace buffer (standard `pcap_stats()` leaves it unset/0). `[HIGH]` |

### C.2 Why Naive Drop Percentages Lie

1. **[FACT][HIGH]** **Filter Distortion on Windows Npcap:** If a BPF filter matches 1% of traffic (`port 443`) on a busy Windows adapter where 1,000,000 raw packets hit the NIC (`ps_recv = 1,000,000`), 10,000 pass the filter, and 5,000 are dropped (`ps_drop = 5,000`), naive `ps_drop / ps_recv = 0.5%` hides a **50% loss rate on filtered traffic**!
2. **[FACT][HIGH]** **Silent `u32` Wraparound:** `struct pcap_stat` uses 32-bit unsigned integers (`u32`). At 1 Mpps, `ps_recv` overflows `2^32` (~4.29 billion packets) in **~71.5 minutes**! Long-running NetChronos flight-recorder sessions must track cumulative `u64` totals via wrapping-delta accumulation (`delta = new.wrapping_sub(prev)`).
3. **[FACT][HIGH]** **Linux `PACKET_STATISTICS` Reset Behavior:** Calling `getsockopt(PACKET_STATISTICS)` resets kernel per-query counters inside `af_packet.c`, and `pcap-linux.c` accumulates them into `handlep->stat`. Thus `cap.stats()` returns cumulative session totals (up to `u32` wraparound), **not** per-interval deltas—NetChronos must compute interval deltas itself.
4. **[FACT][HIGH]** **In-Flight & Upstream Blindness:** `pcap_stats()` may or may not include packets currently sitting unread in the kernel ring (`man 3 pcap_stats`), and `ps_ifdrop == 0` does **not** prove the NIC hardware/driver didn't drop frames upstream of `AF_PACKET` (e.g., `rx_missed_errors` in `ethtool -S`).

### C.3 Honest Drop Measurement Protocol for NetChronos

**[RECOMMENDATION][HIGH]** Track and expose four distinct counters in `/api/status` and the Health Bar, accumulating `u64` deltas safely:
1. **`packets_delivered` (`u64`):** Exact count of packets returned by `cap.next_packet()` into the capture thread.
2. **`kernel_ring_drops` (`u64`):** Accumulated `wrapping_sub` delta of `stat.dropped` (`ps_drop`). Note in UI tooltip: *"Kernel capture buffer overflows; does not prove zero hardware drops."*
3. **`if_drops` (`u64`):** Accumulated `wrapping_sub` delta of `stat.if_dropped` (`ps_ifdrop`), displayed with *"Not reported on all drivers/virtual NICs"* caveat when zero.
4. **`spsc_ring_drops` (`u64`):** Packets delivered by `libpcap` that failed `ring.try_claim()` because the writer thread fell behind.
- **Honest Kernel Drop Ratio Formula:** On Linux (`libpcap`), `kernel_drop_rate = kernel_ring_drops / max(1, packets_delivered + kernel_ring_drops)` (using `packets_delivered` + `kernel_ring_drops` avoids OS `ps_recv` ambiguity!). Always report raw counts alongside percentages.

---

## Section D: Timestamps, Precision & Clock Pitfalls

**[FACT][HIGH]** `libpcap` populates `pcap_pkthdr.ts` (`struct timeval` / `libc::timeval`) from the OS capture backend. Understanding what clock produced `ts`—and when it can **jump backward**—is vital because NetChronos indexes blocks by `(ts_min, ts_max)` and compresses timestamps via delta-of-delta encoding.

### D.1 Software vs Hardware Timestamps & `libpcap` Timestamp APIs

| `libpcap` Constant (`pcap_set_tstamp_type`) | Source & Synchronization | Precision & Behavior | Availability |
|---|---|---|---|
| **`PCAP_TSTAMP_HOST`** (Default) | Kernel software timestamp (`CLOCK_REALTIME` / `ktime_get_real` on Linux; `KeQueryPerformanceCounter` default on Npcap) taken in driver/softirq path (`netif_receive_skb` / NDIS). | Microsecond default (`PCAP_TSTAMP_PRECISION_MICRO`); request nanosecond via `pcap_set_tstamp_precision(Precision::Nano)` (`PCAP_TSTAMP_PRECISION_NANO`). Subject to interrupt/softirq scheduling jitter (tens of us to ms under load). `[HIGH]` | Universal. |
| **`PCAP_TSTAMP_HOST_LOWPREC`** | Coarse OS timer tick (`jiffies` / `KeQuerySystemTime`). | Low precision (1–15.6 ms steps on Windows `TimestampMode=2`). Faster on older hardware, terrible for RTT/1 ms buckets. `[HIGH]` | Linux / Npcap (check `pcap_list_tstamp_types`). |
| **`PCAP_TSTAMP_HOST_HIPREC`** | High-precision host clock synchronized to OS wall clock (`CLOCK_REALTIME`). | Nanosecond resolution if `PRECISION_NANO` requested; still tracks NTP steps/slews. `[HIGH]` | Linux / modern Npcap (`KeQuerySystemTimePrecise`). |
| **`PCAP_TSTAMP_HOST_HIPREC_UNSYNCED`** | High-precision monotonic host counter (not synced to wall clock, e.g., `CLOCK_MONOTONIC` / `QPC`). | **Strictly monotonic** (never jumps backward on NTP step), ideal for packet inter-arrival & RTT deltas, but epoch offset diverges from UTC wall clock. `[HIGH]` | Supported on select Linux kernels / Npcap versions; query `list_tstamp_types()` first! |
| **`PCAP_TSTAMP_ADAPTER`** | NIC Hardware PTP Clock (PHC) synchronized to system clock (e.g., via `ptp4l` / `phc2sys`). | Sub-microsecond / nanosecond physical wire ingress timestamp via `SO_TIMESTAMPING` (`SIOCSHWTSTAMP` + `PACKET_TIMESTAMP`). `[HIGH]` | Physical Linux NICs with PTP hardware support (Intel `i210`/`i40e`/`ice`, Mellanox ConnectX). **Unavailable** on laptop Wi-Fi and WSL2 virtual NICs. |
| **`PCAP_TSTAMP_ADAPTER_UNSYNCED`** | Raw free-running NIC hardware oscillator (`SOF_TIMESTAMPING_RAW_HARDWARE`). | Nanosecond precision, monotonic, zero OS jitter, **completely decoupled from Unix epoch wall clock**. `[HIGH]` | Physical Linux PTP NICs only. |

### D.2 Windows Npcap `TimestampMode` Nuances

**[FACT][HIGH]** Npcap supports a driver registry knob (`HKLM\SYSTEM\CurrentControlSet\Services\npcap\Parameters\TimestampMode`) alongside modern `pcap_set_tstamp_type()` mapping:
- **`0` (Default):** `KeQueryPerformanceCounter` (`QPC`) anchored to boot-time wall clock — microsecond resolution, historically prone to subtle drift vs wall clock or legacy SMP core skew.
- **`2`:** `KeQuerySystemTime` — wall-clock synced, **10–15.6 ms coarse granularity** (breaks 1 ms NetChronos buckets!).
- **`3`:** Raw `RDTSC`.
- **`4` (Win8+):** `KeQuerySystemTimePrecise` — microsecond-grade precision synchronized with wall clock.

### D.3 NTP Jumps, Virtualized Clocks, and NetChronos's Storage Format

1. **[FACT][HIGH]** **NTP Backward Steps Break Naive Monotonic Assumptions:** Default `PCAP_TSTAMP_HOST` derives from `CLOCK_REALTIME` (wall clock). If `chrony`/`systemd-timesyncd`/Windows Time performs a backward clock step (e.g., `-250 ms` after VM resume or WSL2 clock resync after Windows sleep!), packet `i` can arrive with `ts_i < ts_{i-1}`!
   - **Impact on `about.md` Section 12 & 13:** Section 12's `delta-of-delta + zigzag varint` handles negative integers safely (`(n << 1) ^ (n >> 63)`), **HOWEVER** Section 13's sparse time index binary search (`ts_max >= t0`, `ts_min > t1`) and intra-block binary search **silently return wrong results or panic** if timestamps inside a block or across blocks are non-monotonic!
2. **[FACT][MEDIUM]** **WSL2 Hyper-V Virtual NIC Jitter:** Inside WSL2, packets traverse the Windows NDIS stack -> Hyper-V vmbus/vEthernet switch -> Linux guest softirq before `AF_PACKET` stamps `ts`. Bursts can therefore exhibit multi-millisecond batching jitter even if `PRECISION_NANO` is enabled.
3. **[RECOMMENDATION][HIGH]** Request `Precision::Micro` (or `Precision::Nano` stored internally as `u64` nanoseconds or microseconds—documenting honestly as *software timestamps*), query `list_tstamp_types()`, and **enforce a monotonic timestamp guard in the writer thread**: track `last_ts_us = max(last_ts_us, raw_ts_us)` for the primary indexed `ts_us` (or clamp backward jumps to `last_ts_us` while incrementing a `clock_backward_jumps` metric!). That preserves O(log B) binary-search invariants across NTP adjustments and WSL2 VM sleep/wake cycles.

---

## Section E: Link-Layer Types (`DLT_*`), Loopback, `-i any`, and Offload Artifacts

**[FACT][HIGH]** A raw byte slice `&[u8]` from `libpcap` or a `.pcap` file is **NOT guaranteed to start with a 14-byte Ethernet II header**! The framing header is dictated solely by the capture handle/file `Linktype` (`pcap_datalink()`).

### E.1 Linktype Comparison Across Linux, macOS, Windows & `-i any`

| Interface / Source | `libpcap` Linktype | Header Size | Exact Wire/Buffer Layout | Critical Parsing Gotchas |
|---|---|---|---|---|
| **Physical Ethernet / Linux `veth` / Linux `lo`** | `DLT_EN10MB` (`1`) | **14 bytes** (+4B per `0x8100`/`0x88a8` VLAN tag) | `dst_mac[6] \| src_mac[6] \| ethertype_be[2]` | **Linux `lo` uses `DLT_EN10MB`** (fake `00:00:00:00:00:00` MACs, MTU 65536), **NOT** `DLT_NULL`! `[HIGH]` |
| **Linux `-i any` (Modern `libpcap >= 1.10`, Ubuntu 22.04 `1.10.1`, `tcpdump >= 4.99`)** | `DLT_LINUX_SLL2` (`276`) | **20 bytes** | `[0..2]` `protocol_be` (`0x0800`=IPv4, `0x86DD`=IPv6, `0x8100`=VLAN)<br>`[2..4]` reserved (`0`)<br>`[4..8]` `if_index_be` (`u32`)<br>`[8..10]` `arphrd_type_be`<br>`[10]` `packet_type` (`0`=host,`3`=bcast,`4`=outgoing)<br>`[11]` `addr_len`<br>`[12..20]` `src_addr[8]` `[HIGH]` | **Huge `about.md` bug:** `sudo tcpdump -i any` on Ubuntu 22.04 produces `DLT_LINUX_SLL2` (20B), NOT 14B Ethernet! Reading offset 12..14 as EtherType reads `[addr_len, ...]` garbage! Also note Ubuntu 22.04 fixed a `libpcap 1.10.1` VLAN offset regression (`LP #2076398`) on SLL2. `[HIGH]` |
| **Linux `-i any` (Older `libpcap < 1.10` or `-y linux_sll`)** | `DLT_LINUX_SLL` (`113`) | **16 bytes** | `[0..2]` `packet_type_be`<br>`[2..4]` `arphrd_type_be`<br>`[4..6]` `addr_len_be`<br>`[6..14]` `src_addr[8]`<br>`[14..16]` `protocol_be` (EtherType) `[HIGH]` | Legacy `-i any` captures or Wireshark samples often use `DLT_LINUX_SLL` (16B). `protocol_be` is at bytes `14..16`, NOT `12..14`! `[HIGH]` |
| **macOS `lo0` / BSD `lo0` / Windows `Npcap Loopback Adapter` (`NPF_Loopback`)** | `DLT_NULL` (`0`) | **4 bytes** | 4-byte **host-byte-order** (little-endian on x86_64/ARM64) address family `u32` (or check big-endian heuristic):<br>• `2` (`AF_INET`) -> IPv4<br>• `24` (Npcap Windows / OpenBSD), `28` (FreeBSD), `30` (macOS/Darwin), `10` (Linux) -> IPv6 `[HIGH]` | No MAC addresses, no EtherType! Also `DLT_LOOP` (`108`) uses **network (big-endian)** 4-byte AF header. `[HIGH]` |
| **Raw IP / TUN (`tun0`, WireGuard `wg0`)** | `DLT_RAW` (`101`, or `228`/`229`) | **0 bytes** | Starts directly at IPv4 (`version == 4`) or IPv6 (`version == 6`) nibble! `[HIGH]` | No L2 header at all; inspect `(pkt[0] >> 4)` for `4` vs `6`. `[HIGH]` |

### E.2 Linux `lo` & `veth` TSO/GSO Offload Artifacts

- **[FACT][HIGH]** Linux loopback (`lo`, MTU `65536`) and virtual/offloaded NICs (`veth`, physical Ethernet with `tso`/`gso` on) perform **TCP Segmentation Offload (TSO)** and **Generic Segmentation Offload (GSO)** *after* `AF_PACKET` taps outgoing packets!
- **[FACT][HIGH]** Consequences when capturing live TX or `lo` traffic:
  1. `wire_len` and `ip.total_len` routinely exceed `1500` bytes (up to `65535` bytes for `lo` super-frames).
  2. TCP checksums captured on TX/loopback appear invalid (`cksum incorrect`) because checksum computation is deferred to hardware/GSO.
  3. **Flow Table Impact (`about.md` Section 11):** Because NetChronos's `payload_len` feeds `max_seq_end`, `nc-parse` **must** derive `payload_len` from `ipv4.total_len - ihl_bytes - tcp_hdr_bytes` (capped safely via bounds checks, handling `ipv4.total_len == 0` if TSO hardware offload leaves IP total_len zeroed on certain physical TX paths!). For clean wire-realistic testing on `veth`/`lo`, run `sudo ethtool -K <iface> tso off gso off gro off`.

---

## Section F: WSL2 & Windows 11 Host Capture Realities (Builder Environment)

**[FACT][HIGH]** The builder's verified hardware/OS environment is **Windows 11 Home (`10.0.26300`)** with **WSL2 `Ubuntu-22.04`** (`D:\wsl\ext4.vhdx`), **Rust `1.97.1` on `D:\DEV Tools\Rust`**, and **no Npcap or `tshark` installed on Windows**. This shapes every practical constraint of NetChronos:

### F.1 What WSL2 Can and Cannot Capture

| WSL2 Network Mode | Interface Topology | What `libpcap` Inside WSL2 Sees | Promiscuous Mode / Raw L2 / eBPF Limits |
|---|---|---|---|
| **Default NAT Mode** | WSL2 runs inside a lightweight Hyper-V utility VM behind an internal virtual NAT switch (`eth0` virtual NIC -> Windows `vEthernet (WSL)`). | Sees **only traffic entering/leaving the WSL2 VM itself** (`eth0` VM traffic, WSL2 `lo`, WSL2 `veth`/`netns`). **Completely blind to Windows host browser, host Wi-Fi broadcast, or other LAN hosts.** `[HIGH]` | Promiscuous mode on `eth0` has no visibility onto the physical Wi-Fi medium. |
| **Mirrored Mode (`networkingMode=mirrored` in `.wslconfig`)** | Windows host adapters (Wi-Fi/Ethernet) are mirrored virtually into the WSL2 Linux guest for better VPN/LAN/localhost compatibility. | Still routed through a virtualized Hyper-V translation layer; **does NOT grant raw hardware pass-through**. `[HIGH]` | **Promiscuous mode is restricted/unsupported** (sees only traffic destined for/originating from the host/WSL2, not third-party LAN/Wi-Fi traffic). Known bugs cause `select()` delays, bursty packet delivery, and **`tcpdump` hanging on `Ctrl+C`**; kernel L2/eBPF/XDP programs often fail silently. `[HIGH]` |

### F.2 Capturing Real Windows Host Wi-Fi Traffic Without Installing Npcap

- **[FACT][HIGH]** Windows 11 includes **`pktmon.exe` (Packet Monitor)** natively in `C:\Windows\System32\pktmon.exe`—zero third-party drivers or Npcap required. From an elevated Windows terminal:
  ```powershell
  pktmon start --capture --pkt-size 256
  # browse / generate host Wi-Fi traffic, then:
  pktmon stop
  pktmon etl2pcap PktMon.etl --out D:\WebDev PROJECTS\NETChronos\testdata\host_wifi.pcapng
  ```
  *(Note: `pktmon etl2pcap` outputs **`.pcapng`**, not classic `.pcap`! Note also the builder constraint: only run this if/when the user chooses to test live host capture; never modify `C:\` outside standard user capture workflows or during automated research.)*
- **[RECOMMENDATION][HIGH]** Supporting **`.pcapng`** in NetChronos's replay path (via `pcap-file` `3.0.0`) lets the builder capture real Windows 11 Wi-Fi traffic natively using built-in `pktmon` (without needing Npcap!) and immediately replay/analyze it in NetChronos on either Windows or WSL2.

### F.3 WSL2 Kernel Config: `veth` & `netns` vs Missing `tc netem`

- **[FACT][HIGH]** In Microsoft's `WSL2-Linux-Kernel` default configuration (`Microsoft/config-wsl`):
  - `CONFIG_NET_NS=y` (network namespaces) and `CONFIG_VETH=y` (virtual Ethernet pairs) are **enabled by default** (required by Docker Desktop/Podman).
  - **`CONFIG_NET_SCH_NETEM` (`sch_netem`) is DISABLED by default** (`# CONFIG_NET_SCH_NETEM is not set`). Running `sudo tc qdisc add dev ... root netem delay 50ms loss 10%` on a stock WSL2 kernel fails with **`Error: Specified qdisc not found`** or **`RTNETLINK answers: Operation not supported`**!
- **[RECOMMENDATION][HIGH]** Verify `/proc/config.gz` (`zcat /proc/config.gz | grep -E "NET_SCH_NETEM|VETH|NET_NS"`) on Day 1. If `CONFIG_NET_SCH_NETEM` is missing (expected on stock WSL2), **do NOT block Week-4 demo on recompiling a custom WSL2 kernel** (which risks breaking WSL updates and takes significant time). Instead, keep two clean alternatives:
  1. **Primary (zero kernel rebuild):** Build a tiny 80-line **Rust/Python userspace TCP fault-injection proxy** (runs identically on Linux, WSL2, and Windows!) that listens locally, injects deterministic delay (`50–200 ms` tail spikes), drops/retransmits segments via small buffers or `SO_LINGER` RST storms, and emits real local TCP traffic on `lo`/`veth`!
  2. **Optional (full Linux realism):** Compile custom `WSL2-Linux-Kernel` (`bzImage`) enabling `CONFIG_NET_SCH_NETEM=y` if true kernel `netem` packet-drop waveforms are desired.

---

## Section G: Legal, Ethical & Technical Risks on Shared / Campus Networks

**[FACT][HIGH]** Attempting live packet capture or synthetic incident generation (`scapy` SYN flood) on a shared university/campus Wi-Fi network (such as BMU campus Wi-Fi) carries severe technical dead-ends and institutional/legal risks:

1. **Technical Realities of Campus Wi-Fi (802.11):**
   - **Promiscuous Mode Doesn't Sniff Other Users:** On IEEE 802.11, promiscuous mode on a managed-mode Wi-Fi NIC still filters out frames outside your BSS/association; capturing neighbors requires **Monitor Mode (RFMON)**, which Windows Wi-Fi drivers almost universally block and WSL2 virtual NICs cannot expose.
   - **AP Client Isolation:** Campus WLANs enable client/peer-to-peer isolation at the AP, blocking direct wireless frames between student devices.
   - **WPA2/WPA3-Enterprise (802.1X) & Controller Tunneling:** Enterprise campus networks derive unique per-user dynamic pairwise keys via 802.1X/EAP and often encapsulate AP traffic inside CAPWAP/GRE tunnels to central controllers—so even raw RFMON frames from other students are encrypted and unreadable.
2. **Legal, Privacy & Institutional Policy Risks:**
   - **Campus AUP & NAC/IDS Quarantine:** Running `scapy` SYN floods or port scans on a shared campus subnet—even accidentally targeting a broadcast address or campus router—triggers Network Access Control (NAC) / IDS alarms and can get your MAC/student account banned.
   - **Privacy & Legal Exposure (Indian IT Act Sec. 43/66 & Campus Policy):** Capturing third-party traffic (even headers-only: source/dest IPs, DNS queries, MAC addresses) on networks you do not own or administer without explicit authorization violates institutional Acceptable Use Policies and risks statutory unauthorized-interception liability.
- **[RECOMMENDATION][HIGH]** **Strict Isolation Policy:** Live capture and fault/flood generation MUST be restricted exclusively to: (a) an isolated Linux `ip netns` + `veth` pair inside WSL2, (b) `127.0.0.1` loopback, or (c) your own private local lab router/VM subnet—**never** attach `scapy` flood generators to campus Wi-Fi (`wlan0`/bridged Wi-Fi). Explicitly document this isolation boundary in `README.md` and `docs/limitations.md`.

---

## Section H: Rust Crate Ecosystem Audit (Verified 2026-12-14)

### H.1 Crates.io Version & Maintenance Table

| Crate | Latest Version (2026) | Role | Maintenance Status | Native C / OS Deps | Verdict for NetChronos |
|---|---|---|---|---|---|
| **`pcap`** (`rust-pcap/pcap`) | **`2.5.0`** (released Aug 2026; MSRV `1.64`, 2021 ed.; `3.0.0` in dev targeting Rust 2024 / MSRV `1.85+`) `[HIGH]` | Safe high-level bindings to `libpcap` / Npcap (`wpcap`) | **Active** `[HIGH]` | Requires `libpcap-dev` (Linux/WSL2) or Npcap SDK `wpcap.lib` (Windows). Embeds FFI internally via `build.rs` (does **not** use `pcap-sys`). `[HIGH]` | **Use for live capture** behind `#[cfg(feature = "live-pcap")]` so Windows builds without Npcap still succeed. |
| **`pcap-file`** | **`3.0.0`** (released Nov 12, 2026) `[HIGH]` | Pure-Rust reader/writer for both **`.pcap`** and **`.pcapng`** | **Active** (`byteorder_slice ^3.0`, `thiserror ^2.0`) `[HIGH]` | **None** (100% pure Rust). | **Use for `.pcapng` (and fallback `.pcap`) replay** across Windows & WSL2! |
| **`pcap-parser`** | **`0.17.0`** `[HIGH]` | Pure-Rust zero-copy streaming PCAP/PCAPNG parser (`nom`-based) | **Active / Stable** `[MEDIUM]` | **None** (pure Rust). | Good alternative to `pcap-file`; `pcap-file 3.0.0` has cleaner ergonomics for block iteration/writing. |
| **`etherparse`** | **`0.21.1`** `[HIGH]` | Zero-allocation packet slicer/builder (Eth, VLAN, IPv4/v6, TCP/UDP, ICMP, ARP) | **Very Active** `[HIGH]` | **None** (pure Rust). | **Do NOT use in `nc-parse` hot path** (Rule 1 / learning goal: hand-write `nc-parse`); **DO use in test suites** to cross-verify our hand-written parser & generate synthetic test frames! |
| **`pnet`** (`libpnet`) | **`0.35.0`** (>2 yrs since crates.io bump) `[HIGH]` | Packet crafting + datalink capture | **Maintenance / Stagnant** (backlog, macro/UB caveats noted historically) `[HIGH]` | Needs WinPcap/Npcap SDK on Windows for `pnet_datalink`. | **Avoid** for v1; `pcap` + hand-written parser is cleaner, faster, and actively maintained. |
| **`pcap-sys`** | **`0.1.3`** (Note: **`libpcap-sys`** is NOT the active crates.io crate) `[HIGH]` | Unsafe raw C FFI bindings to `libpcap` | **Minimal / Low-churn** `[MEDIUM]` | `libpcap` / `wpcap` + `pkg-config`/`winapi`. | Unnecessary; `rust-pcap/pcap` already embeds maintained FFI bindings. |
| **`rpcap`** | **`1.0.0`** `[HIGH]` | Pure-Rust reader/writer for **classic `.pcap` files ONLY** | **Stable / Narrow** `[MEDIUM]` | **None**. | **Watch the name!** It is **NOT** remote capture (`rpcap://`) and **NOT** `.pcapng`. Skip in favor of hand-rolled `.pcap` + `pcap-file 3.0.0`. |
| **`aya` / `aya-ebpf`** | **`0.16.0` / `0.3.0`** `[HIGH]` | Pure-Rust eBPF loader & kernel-space crate (`RingBuf`, XDP, TC) | **Very Active** `[HIGH]` | Requires Linux >= 5.8, nightly/bpf-linker. | **Post-v1 / Stretch only** (Linux-only, steep verifier curve). |
| **`xsk-rs`** / `afxdp` | **`0.11.0`** / `0.4.0` `[HIGH]` | Rust bindings for Linux `AF_XDP` (`XSK` + `UMEM`) | **Active** (`xsk-rs` Rust 2024 ed.) `[MEDIUM]` | Requires `libxdp` + `libbpf` + Linux XDP NIC. | **Post-v1 / 10G Stretch only**. |

### H.2 `pcap` `2.5.0` API Gotchas

1. **[FACT][HIGH]** **`next_packet(&mut self)` Borrow Lifetime:**
   `Capture<T: Activated>::next_packet(&mut self) -> Result<Packet<'_>, Error>` returns `Packet<'a>` containing `header: &'a PacketHeader` and `data: &'a [u8]` borrowing directly from `libpcap`'s ring buffer (`&mut self`).
   - **Gotcha 1 (Cross-thread send):** You **cannot** move `Packet<'_>` into an SPSC ring or channel—you **must** copy `min(packet.data.len(), SLOT_BYTES)` bytes into the preallocated SPSC slot inside the capture loop (which aligns directly with NetChronos's fixed-slot SPSC ring!).
   - **Gotcha 2 (Borrow conflict with `stats()`):** Calling `cap.stats()` requires `&mut self`. You **must** let `Packet<'_>` drop (end its scope) before polling `cap.stats()` periodically (e.g., every 1,000 packets or every 100 ms timeout tick)!
2. **[FACT][HIGH]** **`pcap::Activated` Trait:**
   `Activated` abstracts `Capture<Active>` and `Capture<Offline>` so a single generic capture loop can drive both live interfaces and `.pcap` files via `libpcap`. **However**, `cap.stats()` is only valid on `Capture<Active>` (calling `stats` on `Offline` returns an error), and `Capture<Offline>` requires `libpcap` installed—meaning it **breaks compilation on Windows 11 without Npcap SDK**!
3. **[FACT][HIGH]** **Windows `wpcap.lib` Linker Requirement:**
   `pcap` `2.5.0`'s `build.rs` links against `wpcap.lib` at compile time on Windows (`LIB` env var pointing to Npcap SDK `/Lib/x64`), and requires Npcap (`wpcap.dll` in `System32\Npcap`) at runtime. Because this builder's Windows 11 Home host does **not** have Npcap installed, putting `pcap` as a mandatory unconditional dependency in `nc-capture/Cargo.toml` will **break `cargo test` and `cargo build` natively on Windows**! (Note: `rust-pcap` `3.0.0` in development is adding dynamic runtime loading on Windows, still requiring Npcap at runtime for live capture).

---

## Section I: Explicit Challenges to `about.md` (Section 8, Section 10, Section 18, Section 21)

The pre-build audit uncovered **7 concrete engineering flaws** in `about.md` that would cause Day-1 test failures, silent packet misparsing, or demo breakage if followed literally:

1. **CRITICAL BUG — `about.md` Line 717 (`sudo tcpdump -i any -w testdata/sample.pcap -c 20000`) + Line 360 (`Ethernet II`) + Line 723 (Day-1 golden test):**
   - **[FACT][HIGH]** On Ubuntu 22.04 (`libpcap 1.10.1` + `tcpdump 4.99+`), `tcpdump -i any` **does NOT produce 14-byte Ethernet II (`DLT_EN10MB`) frames!** It writes **`DLT_LINUX_SLL2` (20-byte Linux Cooked Capture v2)**—or on older distros, `DLT_LINUX_SLL` (16-byte Linux Cooked Capture v1).
   - **Failure impact:** If Day-1 `nc-parse` assumes Ethernet II (Section 10 line 360) and slices bytes `12..14` as EtherType + offset `14` as IPv4, **100% of packets in `testdata/sample.pcap` will fail to parse or misalign**, breaking Day-1's golden test against `tshark`!
   - **Fix:** Support `LinkType` dispatch (`DLT_EN10MB`, `DLT_LINUX_SLL2`, `DLT_LINUX_SLL`, `DLT_NULL`) in `nc-capture`/`nc-parse` from Day 1, and capture interface-specific Ethernet tests with `-i eth0` or `-i lo` when testing raw Ethernet II.

2. **CONTRASTING TRAP — `about.md` Line 224 (`"immediate mode or small read timeout"`):**
   - **[FACT][HIGH]** `about.md` treats `immediate_mode` and small `read_timeout` as interchangeable. In Linux `pcap-linux.c`, setting `immediate_mode(true)` **disables `TPACKET_V3` block batching and forces fallback to `TPACKET_V2`**, raising CPU/wakeup overhead under load.
   - **Fix:** Explicitly mandate `immediate_mode = false` + `timeout = 25 ms` on Linux to keep `TPACKET_V3` active.

3. **TRUNCATION BUG — `about.md` Line 222 (`snaplen = 128`) vs Line 360 & 364 (VLAN + TCP + DNS):**
   - **[FACT][HIGH]** `SLL2` (20B) + 802.1Q VLAN (4B) + max IPv4 options (60B) + max TCP options (60B) = **144 bytes** (> 128B). Even standard Ethernet II (14B) + max IPv4 (60B) + max TCP (60B) = **134 bytes** (> 128B). For DNS (Line 364), `snaplen = 128` truncates long QNAMEs and most response answers.
   - **Fix:** Raise default `snaplen` to **256 bytes** (keeping fixed SPSC slot size at 288 or 320 bytes—still ~5 cache lines, zero heap allocation).

4. **BROKEN WINDOWS BUILD — `about.md` Line 217–218 & 233 (`pcap` crate + `Windows: Npcap installed`):**
   - **[FACT][HIGH]** The builder's Windows 11 Home host has Rust `1.97.1` on `D:\DEV Tools\Rust` and **no Npcap / `tshark` installed**. Unconditionally depending on `pcap` (which links `wpcap.lib`) breaks native Windows builds (`cargo test`), violating smooth local workflow.
   - **Fix:** Separate `nc-capture`'s pure-Rust replay path (hand-written `.pcap` + `pcap-file 3.0.0` for `.pcapng`) from the optional `#[cfg(feature = "live-pcap")]` backend (`pcap 2.5.0`), so all unit tests, replay, storage, query, and server crates compile and pass natively on Windows without Npcap, while live capture runs inside WSL2 Ubuntu-22.04 (or Windows if Npcap SDK is ever added).

5. **INCOMPLETE DROP TELEMETRY — `about.md` Line 225 (`read libpcap's own drop stats`):**
   - **[FACT][HIGH]** `about.md` ignores that `ps_recv` counts post-filter packets (including drops) on Linux vs **all unfiltered adapter packets** on Windows Npcap, ignores `u32` wraparound at ~4.29B packets, and ignores `ps_ifdrop` silently returning `0` on virtual/Windows NICs.
   - **Fix:** Normalize drop ratio against `(packets_delivered + kernel_ring_drops)`, accumulate `u64` wrapping deltas, and document OS driver caveats in the Health Bar.

6. **WSL2 DEMO BLOCKER — `about.md` Line 235, 693, 719 & 851 (`develop on WSL2` + `scripts/netem_loss.sh`):**
   - **[FACT][HIGH]** Stock WSL2 kernels disable `CONFIG_NET_SCH_NETEM` (`tc netem` fails with `Specified qdisc not found`), and WSL2 cannot sniff host Wi-Fi in promiscuous mode. Furthermore, `tshark` is not on the Windows host, so golden tests must invoke `tshark` inside WSL2 Ubuntu or CI.
   - **Fix:** Ship a pure-userspace Rust/Python fault-injecting TCP proxy alongside `netem_loss.sh` (probe `tc netem` first), and capture Windows host Wi-Fi via native `pktmon` -> `.pcapng` when real host traffic is needed.

7. **TIMESTAMP & OFFLOAD BLIND SPOTS — `about.md` Line 239, 393 & 530:**
   - **[FACT][HIGH]** Software timestamps (`CLOCK_REALTIME`) can step backward under NTP or WSL2 sleep/wake resync, breaking Section 13's `O(log B)` block binary search; meanwhile Linux `lo`/`veth` GSO/TSO produces >1500B super-packets with uncomputed checksums that confuse naive `payload_len` logic.
   - **Fix:** Enforce a monotonic timestamp guard (`ts_us = ts_us.max(prev_ts_us)`) in the ingest writer, handle GSO large segments cleanly, and disable TSO/GSO on test `veth` pairs (`ethtool -K ... tso off gso off`) when validating MTU-sized wire retransmissions.

---

## Section J: Recommended v1 Capture Architecture (`nc-capture`)

### J.1 Crate & Trait Boundaries

**[RECOMMENDATION][HIGH]** Structure `crates/nc-capture` around a clean, platform-independent `PacketSource` abstraction so `nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, and `nc-server` never depend on `libpcap` or `Linktype` C enums:

```rust
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LinkType {
    Ethernet = 1,     // DLT_EN10MB (14B + optional 802.1Q/QinQ)
    LinuxSll = 113,   // DLT_LINUX_SLL (16B cooked v1)
    LinuxSll2 = 276,  // DLT_LINUX_SLL2 (20B cooked v2)
    LoopbackNull = 0, // DLT_NULL (4B host-order AF family)
    RawIp = 101,      // DLT_RAW (0B, direct IPv4/IPv6)
}

#[repr(C)]
pub struct PacketSlot {
    pub ts_us: u64,        // monotonic-guarded software timestamp (us since epoch)
    pub wire_len: u32,     // original packet length from wire/file
    pub cap_len: u16,      // min(wire_len, 256)
    pub link_type: u8,     // LinkType as u8
    pub flags: u8,         // bit 0: truncated, bit 1: clock_clamped
    pub data: [u8; 256],   // fixed 256B payload buffer -> total struct = 272B (pad to 320B or 288B)
}
```

### J.2 Live vs Replay Backends

- **Replay Path (Always Compiled, Zero Native C Deps):**
  1. **Classic `.pcap` reader (hand-written, ~120 LoC):** Supports both little-endian (`0xa1b2c3d4` us, `0xa1b23c4d` ns) and big-endian (`0xd4c3b2a1` us, `0x4d3cb2a1` ns) magic numbers, maps global header `network` field to `LinkType`, and streams records via buffered `BufReader` directly into `PacketSlot`. Great systems learning & zero dependency overhead.
  2. **`.pcapng` reader (via `pcap-file = "3.0.0"`):** Handles Interface Description Blocks (`IDB` -> per-interface `LinkType` & `if_tsresol`!) and Enhanced Packet Blocks (`EPB`), enabling direct ingest of Wireshark captures and Windows 11 **`pktmon etl2pcap`** traces.
- **Live Path (`#[cfg(feature = "live-pcap")]`, `pcap = "2.5.0"`):**
  - Enabled by default on Linux/WSL2 dev builds (`cargo build --features live-pcap`), disabled on default Windows builds without Npcap SDK so `cargo test` always passes.
  - Configuration: `snaplen(256)`, `buffer_size(16 * 1024 * 1024)` (16 MiB), `timeout(25)` (25 ms), `immediate_mode(false)` on Linux (`true` only on macOS/Windows `#[cfg(not(target_os = "linux"))]`), `promisc(cfg.promisc)`.
  - Stats polling: Every `1024` packets **or** on `Error::TimeoutExpired` (once the `Packet<'_>` borrow is dropped!), call `cap.stats()` and update `AtomicU64` counters using wrapping 32-bit delta accumulation.

### J.3 Link-Layer Normalization in `nc-parse`

**[RECOMMENDATION][HIGH]** Write a single zero-copy L2 dispatcher `strip_link_layer(link: LinkType, buf: &[u8]) -> Result<(L3Proto, &[u8]), ParseError>` before IPv4 parsing:
- `Ethernet`: validate `len >= 14`; read `ethertype` at `12..14`; loop up to 2 VLAN tags (`0x8100`, `0x88a8`) advancing by `4` bytes; yield `(ethertype, &buf[offset..])`.
- `LinuxSll2`: validate `len >= 20`; read `ethertype` at **`0..2`**; if `0x8100` handle 4-byte VLAN tag; yield `(ethertype, &buf[20..])`.
- `LinuxSll`: validate `len >= 16`; read `ethertype` at **`14..16`**; yield `(ethertype, &buf[16..])`.
- `LoopbackNull`: validate `len >= 4`; check 4-byte host-endian `u32` (and big-endian fallback if high bytes non-zero for `DLT_LOOP`-like traces): `2` -> IPv4 (`0x0800`), `10 | 23 | 24 | 28 | 30` -> IPv6 (`0x86DD`); yield `(proto, &buf[4..])`.
- `RawIp`: validate `len >= 1`; switch on `buf[0] >> 4` (`4` -> IPv4, `6` -> IPv6).

---

## Section K: Safe Local Traffic Generation & Reproducible Test Plan

**[RECOMMENDATION][HIGH]** Never touch campus/shared interfaces for synthetic load or incident demos. Build reproducible test scenarios using three isolated, strictly local tiers:

1. **Tier 1 — Isolated Linux `ip netns` + `veth` Pair (WSL2 `Ubuntu-22.04`):**
   - `CONFIG_VETH=y` and `CONFIG_NET_NS=y` are built into WSL2's kernel. Create two isolated namespaces (`ns_srv`, `ns_cli`) connected via `veth0 <-> veth1` (`10.99.0.1/24 <-> 10.99.0.2/24`).
   - Run `sudo ethtool -K veth0 tso off gso off gro off` (and same on `veth1`) when MTU-accurate segment sizes & clean checksums are needed.
   - Capture inside `ns_srv` on `veth0` (`DLT_EN10MB` Ethernet II!) with NetChronos (`sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netchronos`).
   - Drive realistic baseline traffic using `iperf3 -s` / `iperf3 -c 10.99.0.1` and a local Rust/Python HTTP server + client; run `scapy` SYN flood (`RandShort()` ports, half-open SYNs to `10.99.0.1:8080` with `iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP` in `ns_cli` so the kernel doesn't auto-reset Scapy's half-open connections!) exclusively inside `ns_cli`!

2. **Tier 2 — Handling Missing `tc netem` in Stock WSL2:**
   - Probe `zcat /proc/config.gz | grep CONFIG_NET_SCH_NETEM`.
   - If absent (default WSL2): run a **pure-userspace fault-injecting TCP proxy** (`scripts/fault_proxy.py` or a small Rust binary) listening on `127.0.0.1:9000` -> `127.0.0.1:8080` that introduces artificial RTT jitter (50–300 ms latency tail spike) and drops/delays ACKs or aborts connections with `SO_LINGER(0)` (`RST` storm!), OR uses `iptables -m statistic --mode random --probability 0.10 -j DROP` inside `ns_srv` (note: check if `xt_statistic` is compiled in WSL2 kernel first) to force real Linux TCP kernel retransmissions (`RETRANSMIT SPIKE`)!
   - If custom kernel compilation is preferred, enable `CONFIG_NET_SCH_NETEM=y` in `WSL2-Linux-Kernel` and load `bzImage` via `.wslconfig`.

3. **Tier 3 — Host Real Traffic Capture Without Npcap:**
   - Capture real Windows 11 Wi-Fi traffic on the host using built-in `pktmon start --capture --pkt-size 256` -> `pktmon stop` -> `pktmon etl2pcap ... --out sample_win.pcapng` -> copy to WSL2/repo `testdata/` and replay through NetChronos (stays offline/safe and tests `.pcapng` + real TLS/DNS/QUIC traffic).

---

## Section 5.1: Verification Plan (Verify)

Before declaring Day-1 capture and Week-4 benchmarks complete, execute these concrete verification checks:

1. **WSL2 Kernel & `libpcap` Capability Probe (WSL2 `Ubuntu-22.04`):**
   - Run `zcat /proc/config.gz | grep -E "CONFIG_VETH|CONFIG_NET_NS|CONFIG_NET_SCH_NETEM"` and `tcpdump --version` to record exact `libpcap` version (`1.10.x`) and whether `netem` is present or proxy/iptables fallback is required.
2. **Linktype Matrix Test (WSL2):**
   - Capture 50 packets each on `-i lo` (`DLT_EN10MB`), `-i any` (`DLT_LINUX_SLL2`), and `-i veth0` (`DLT_EN10MB`), plus test a `.pcapng` exported from `pktmon` or Wireshark samples (`DLT_NULL` + `DLT_LINUX_SLL`). Verify `nc-capture` + `nc-parse` matches `tshark -r <file> -T fields -e frame.len -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.flags` **100% identically** on every frame.
3. **`TPACKET_V3` vs `immediate_mode` Drop Knee Benchmark (WSL2 `veth`):**
   - Drive increasing pps (`10k`, `50k`, `100k`, `250k+` pps via `iperf3 -u -b ...` or Rust UDP pacer across `veth0`/`veth1`) and measure `kernel_ring_drops` + `spsc_ring_drops` + CPU% with `immediate_mode(false), timeout(25)` vs `immediate_mode(true)`. Confirm `TPACKET_V3` lowers CPU/drop rate at high pps.
4. **Windows Host Build Gate Test (Windows 11, Rust `1.97.1`):**
   - Run `cargo test --workspace` natively on Windows (`D:\WebDev PROJECTS\NETChronos`) **without** `live-pcap` feature and verify 100% pass rate (proving zero accidental `wpcap.lib` linker failures on the Windows host).
5. **Non-Monotonic Clock & GSO Fuzz/Unit Tests:**
   - Unit-test `nc-store` / `nc-capture` with synthetic backward timestamp jumps (`-500 ms` mid-stream) and `65,535`-byte `lo` GSO super-packets (`cap_len = 256`, `wire_len = 65535`); assert binary-search block queries return exact ranges and parser never panics or underflows `payload_len`.

---

## Section 5.2: Red-Team Review (Adversarial Failure Modes)

| # | Attack / Failure Scenario | Root Cause | Blast Radius | Concrete Mitigation |
|---|---|---|---|---|
| 1 | **Day-1 Golden Test Explodes on `-i any`** | `about.md` line 717 uses `tcpdump -i any`, producing 20B `DLT_LINUX_SLL2` frames; naive Ethernet parser reads offset 12..14 and misparses every packet. | Total parser failure on Day 1. | Explicit `LinkType` enum + L2 dispatch (`EN10MB`, `SLL2`, `SLL`, `NULL`, `RAW`) before L3 parsing. |
| 2 | **Backward NTP / WSL2 Clock Step Corrupts Time Index** | `CLOCK_REALTIME` steps backward after laptop sleep/WSL2 time sync; `ts_min`/`ts_max` block ranges overlap or go out of order, breaking Section 13 binary search. | Silent missing/corrupted query results in UI timeline. | Monotonic-guarded `ts_us` on ingest (`max(raw, prev)`), increment `clock_clamped` diagnostic counter, and test with unit tests. |
| 3 | **`immediate_mode` Kills `TPACKET_V3` Under Demo Burst** | Following `about.md` line 224 (`immediate_mode(true)`) silently disables `TPACKET_V3` in `pcap-linux.c`, causing `TPACKET_V2` wakeups and premature kernel drops. | Spurious kernel drops on demo GIF and lowered benchmark knee. | Force `immediate_mode(false)` + `timeout(25)` on Linux; set `buffer_size = 16 MiB`. |
| 4 | **`u32` `pcap_stats()` Overflow on Long Capture** | `ps_recv`/`ps_drop` are `u32` in C `libpcap` and `pcap::Stat`; wraps at `4.29B` packets (~71 min at 1 Mpps) or confuses signed subtraction. | Negative/reset drop rates in Health Bar. | Accumulate `u64` totals via `new.wrapping_sub(prev)` deltas; treat `ps_recv` cautiously on Windows Npcap. |
| 5 | **Windows Cargo Build Fails (`LNK1181: cannot open input file 'wpcap.lib'`)** | `pcap` crate unconditionally compiled on Windows 11 host where Npcap SDK is absent. | Blocks local Windows coding & CI matrix. | Gate `pcap = "2.5.0"` behind `#[cfg(feature = "live-pcap")]`; keep replay pure-Rust. |
| 6 | **GSO 64 KB Loopback Frames Skew Retransmit & Byte Metrics** | Linux `lo` / `veth` sends unsegmented GSO frames up to `65535` bytes with bad checksums before NIC segmentation. | Bogus `payload_len` or spurious retransmission alarms during `lo` testing. | Bound `payload_len` from `min(ip_total_len, wire_len)` safely; run `ethtool -K veth0 tso off gso off` for MTU-accurate tests. |
| 7 | **Week-4 Demo Stalls on `tc netem` Error in WSL2** | `about.md` line 851 assumes `scripts/netem_loss.sh` works, but stock WSL2 omits `CONFIG_NET_SCH_NETEM`. | No reproducible packet loss/latency incident for Demo GIF. | Probe `/proc/config.gz` early; ship userspace fault-injection proxy / `iptables` loss fallback in `scripts/`. |

---

## Section 5.3: Architecture Decision Records (ADRs)

### ADR-5.1: Capture Backend Split (Optional `pcap` 2.5.0 Live + Pure-Rust Replay)
- **Status:** Proposed (2026-12-14)
- **Context:** `libpcap` (`pcap` `2.5.0`) provides mature cross-OS live capture (`TPACKET_V3` on Linux, BPF on macOS, Npcap on Windows), whereas `AF_XDP`/`eBPF` are Linux-only and complex, and `DPDK`/`netmap` break normal OS/WSL2 networking. Meanwhile, the builder's Windows 11 host lacks Npcap SDK (`wpcap.lib`).
- **Decision:** Implement `nc-capture` with two cleanly decoupled paths behind `PacketSource`: (1) an always-compiled **pure-Rust replay backend** (hand-written classic `.pcap` reader + `pcap-file` `3.0.0` for `.pcapng` including `pktmon` traces), and (2) an **optional `live-pcap` feature** wrapping `pcap` `2.5.0`.
- **Consequences:** `cargo test` and replay/storage/UI development run natively on both Windows 11 and WSL2 without Npcap; live capture runs cleanly on WSL2/Linux (and Windows if Npcap + SDK are installed later). Revisit `AF_XDP` (`xsk-rs`) or eBPF `RingBuf` (`aya`) only post-`v0.1.0`.

### ADR-5.2: Explicit Multi-Linktype Dispatch & `snaplen = 256`
- **Status:** Proposed (2026-12-14)
- **Context:** `about.md` assumes 14-byte Ethernet II and `snaplen = 128`, contradicting `tcpdump -i any` (`DLT_LINUX_SLL2` 20B / `DLT_LINUX_SLL` 16B), Windows/macOS loopback (`DLT_NULL` 4B), and max IPv4/TCP options + DNS question/answer parsing.
- **Decision:** Carry `LinkType` per packet/segment (`Ethernet`, `LinuxSll2`, `LinuxSll`, `LoopbackNull`, `RawIp`), dispatch L2 framing before L3 parsing, and raise default `snaplen` from `128` to **`256` bytes** (`PacketSlot` fixed at 288/320B).
- **Consequences:** Slight ~1.5x ring memory increase per slot (still ~2.8 MiB for an 8,192-slot SPSC ring—fits comfortably in L3 cache), completely eliminating `-i any`, VLAN, option-heavy TCP, and DNS truncation bugs.

### ADR-5.3: Linux `TPACKET_V3` Preservation & Monotonic Timestamp Guard
- **Status:** Proposed (2026-12-14)
- **Context:** Setting `immediate_mode(true)` silently disables `TPACKET_V3` in `pcap-linux.c`; wall-clock `CLOCK_REALTIME` timestamps can step backward under NTP/WSL2 sleep-wake, breaking block binary search; `pcap_stats()` `ps_recv` differs across OSes and uses `u32`.
- **Decision:** On Linux live captures, set `immediate_mode(false)`, `timeout(25)` ms, and `buffer_size(16 MiB)`. Poll `cap.stats()` outside `Packet<'_>` scope with `u64` wrapping deltas, compute kernel drop ratio using `packets_delivered + kernel_ring_drops`, and clamp ingest `ts_us = max(raw_ts_us, prev_ts_us)` while counting clamps.
- **Consequences:** Preserves full `TPACKET_V3` burst batching, guarantees O(log B) time-index invariants, and yields honest cross-OS drop reporting.

### ADR-5.4: Isolated Local Traffic Generation & WSL2 Loss Fallback
- **Status:** Proposed (2026-12-14)
- **Context:** Campus Wi-Fi capture/flooding is technically crippled (802.11 managed filtering, client isolation, 802.1X encryption) and poses AUP/legal risks; WSL2 stock kernels enable `veth`/`netns` but disable `CONFIG_NET_SCH_NETEM`.
- **Decision:** Restrict all live capture and synthetic attacks to isolated WSL2 `ip netns` + `veth` pairs (`ethtool -K ... tso off gso off` for wire-sized testing) and `lo`. Provide a userspace fault-injection proxy alongside `netem_loss.sh` if `sch_netem` is absent, and use Windows `pktmon etl2pcap` for offline replay of real host Wi-Fi captures.
- **Consequences:** Zero campus-network risk, zero blocker from WSL2 kernel defaults, and reproducible Week-4 incident demos.

---

## Sources & References (Verified 2026-12-14)

- **Project Spec:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (Sections 7, 8, 10, 11, 12, 13, 18, 21, 22, 26, 27)
- **Rust Crates (`crates.io` / `docs.rs` / GitHub):**
  - `pcap` `v2.5.0` (`rust-pcap/pcap`): `crates.io/crates/pcap`, `docs.rs/pcap/latest/pcap/`, `github.com/rust-pcap/pcap` (`Capture::next_packet`, `Activated`, `Stat`, `build.rs` `wpcap.lib` linking)
  - `pcap-file` `v3.0.0`: `crates.io/crates/pcap-file`, `docs.rs/pcap-file/latest/pcap_file/`
  - `pcap-parser` `v0.17.0`: `crates.io/crates/pcap-parser`
  - `etherparse` `v0.21.1`: `crates.io/crates/etherparse`, `docs.rs/etherparse/latest/etherparse/`
  - `pnet` `v0.35.0`: `crates.io/crates/pnet`, `github.com/libpnet/libpnet`
  - `pcap-sys` `v0.1.3`: `crates.io/crates/pcap-sys`; `rpcap` `v1.0.0`: `crates.io/crates/rpcap`
  - `aya` `v0.16.0` / `aya-ebpf` `v0.3.0`: `crates.io/crates/aya`, `docs.rs/aya`
  - `xsk-rs` `v0.11.0` / `afxdp` `v0.4.0`: `crates.io/crates/xsk-rs`, `crates.io/crates/afxdp`
- **`libpcap`, Kernel & OS Capture Docs:**
  - `libpcap` Linux backend: `github.com/the-tcpdump-group/libpcap/blob/master/pcap-linux.c` (`TPACKET_V3` vs `immediate_mode` fallback to `TPACKET_V2`, `tp_retire_blk_tov`, `PACKET_STATISTICS`, `PACKET_TIMESTAMP`, `SOF_TIMESTAMPING_RAW_HARDWARE`)
  - `libpcap` man pages (`man7.org`): `pcap_stats(3pcap)`, `pcap-tstamp(7)`, `pcap_set_immediate_mode(3pcap)`, `pcap_set_buffer_size(3pcap)`, `pcap_set_tstamp_type(3pcap)`
  - Link-layer types (`tcpdump.org` / `wireshark.org` / Ubuntu 22.04 `libpcap1 1.10.1`): `DLT_LINUX_SLL` (16B), `DLT_LINUX_SLL2` (20B, default for `-i any` since `libpcap 1.10` / `tcpdump 4.99`, Ubuntu Launchpad bug `#2076398`), `DLT_NULL` (`AF_INET=2`, `AF_INET6=24/28/30/23`), Linux `lo` `DLT_EN10MB` + GSO/TSO
  - Npcap docs (`npcap.com`): `pcap_stats` (`ps_recv` pre-filter) vs `pcap_stats_ex` (`ps_capt`), `NPF_Loopback` (`DLT_NULL` with `AF_INET6=24`), `TimestampMode` (`0`/`2`/`3`/`4`), `PacketSetMinToCopy` / `PacketSetReadTimeout`
  - macOS BPF (`pcap-bpf.c`): `/dev/bpf*`, `BIOCIMMEDIATE`, `BIOCGSTATS` (`bs_recv`, `bs_drop`)
- **WSL2 & Windows Networking Docs:**
  - `github.com/microsoft/WSL2-Linux-Kernel` (`Microsoft/config-wsl`: `CONFIG_NET_NS=y`, `CONFIG_VETH=y`, `# CONFIG_NET_SCH_NETEM is not set`)
  - Microsoft Learn `pktmon`: `pktmon start --capture`, `pktmon etl2pcap` native Windows 11 capture to `.pcapng` without Npcap
  - WSL2 Mirrored Mode networking & `tcpdump` promiscuous / raw-socket limitations
