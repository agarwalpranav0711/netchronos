# Domain 19: Development Environment, Tooling & Packaging Strategy

**Priority:** P0 (Blocking Day-1 Setup)  
**Date:** 2026-12-14  
**Target Spec:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (especially [Section 18](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L681-L725), [Section 8](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L213-L255), [Section 17](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L637-L677), [Section 20](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L785-L799), [Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L803-L837), [Section 22](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L840-L860))  
**Target Host:** ASUS Vivobook K3605VC · Intel Core i5-13420H (8C/12T) · 16 GB RAM · Windows 11 Home (`10.0.26300`) · WSL2 `Ubuntu-22.04` + `docker-desktop`  
**Hard Disk Policy:** `C:\` (~24 GB free) is strictly read-only for NetChronos toolchains, caches, build artifacts, swap, and VHDX growth. All mutable state lives on `D:\` (~123 GB free).

---

## Executive Summary

NetChronos should be built inside **WSL2 `Ubuntu-22.04`** using native Linux `ext4` (`~/work/netchronos` inside `D:\wsl\ext4.vhdx`), **never** inside `/mnt/d/WebDev PROJECTS/NETChronos` over the 9P filesystem bridge, and **never** targeting Windows MSVC + Npcap as the primary path. However, our audit uncovered four critical Day-1 blockers in [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) and the default Windows/WSL2 setup that will silently burn `C:\` disk space, stall builds, or break Week 1–4 deliverables if left unaddressed:

1. **Hidden `C:\` VHDX Leaks:** Even when `D:\wsl\ext4.vhdx` is present, WSL2's default `swapFile` (`%USERPROFILE%\AppData\Local\Temp\swap.vhdx`) and Docker Desktop's VM disk (`docker_data.vhdx` / `ext4.vhdx` under `%LOCALAPPDATA%\Docker\wsl\`) default to `C:\`, and `Ubuntu-22.04`'s active registry `BasePath` must be verified against `D:\wsl` before installing toolchains.
2. **Stock WSL2 Kernel Lacks `CONFIG_NET_SCH_NETEM` & Matching `perf`:** `tc qdisc ... netem` (`scripts/netem_loss.sh` in [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L671)) fails out of the box on stock WSL2 kernels (`Error: Specified qdisc not found`), and `linux-tools-generic` cannot match the Microsoft kernel for `perf` / `cargo-flamegraph`.
3. **Ubuntu 22.04 `apt install nodejs npm` Trap:** `about.md` Section 18 instructs `sudo apt install ... nodejs npm`, which installs **Node.js `v12.22.9`** (EOL) on Jammy and breaks modern TypeScript/Vite tooling, while running Windows `pnpm` (`D:\global-npm`) against WSL2 `ext4` crosses `\\wsl.localhost` 9P in reverse.
4. **Miri & Static `musl` Friction with `libpcap`:** Miri cannot execute `libpcap` FFI calls, and `pcap` (`2.5.0`) has no bundled pure-Rust `libpcap-src` for `x86_64-unknown-linux-musl` cross-builds. Workspace crate isolation (`nc-capture` isolated from `nc-ring`/`nc-parse`/`nc-store`) and feature-gated `replay`-only static builds resolve both cleanly.

---

## A. Verified Hardware, OS, and Disk Isolation Baseline

### Verified Host Inventory (2026-12-14)

| Layer | Observed State | Engineering Implication for NetChronos |
|---|---|---|
| **Hardware** | ASUS Vivobook K3605VC, Intel Core i5-13420H (8C/12T hybrid P+E architecture), 16 GB RAM | 16 GB total RAM is tight when Windows 11 + Chrome + VS Code + WSL2 (`rustc` fat LTO) run simultaneously. Hybrid P-cores vs E-cores cause bimodal microbenchmark variance unless benchmark threads are pinned. |
| **Host OS** | Windows 11 Home (`10.0.26300`) | Home edition lacks built-in Hyper-V Manager GUI, though WSL2 runs on the underlying Windows hypervisor (`Virtual Machine Platform`). |
| **WSL2 / Containers** | `Ubuntu-22.04` (`D:\wsl\ext4.vhdx` present), `docker-desktop` | `D:\wsl\ext4.vhdx` confirms a `D:\` WSL2 image exists, **but** registry `BasePath`, `.wslconfig` `swapFile`, and `docker-desktop` VHDX location still need explicit verification so nothing writes to `C:\`. |
| **Windows Tooling** | `rustc 1.97.1` / `cargo 1.97.1` (`stable-x86_64-pc-windows-msvc`) on `D:\DEV Tools\Rust`, `pnpm` on `D:\global-npm`, `Node v22.20.0`, `Python 3.11.9` | Keep Windows tooling on `D:\` for host-side tasks, UI viewing, or pure-Rust Windows checks, **not** as the primary packet-capture engine toolchain. |
| **Missing on Windows** | `tshark`, `dumpcap`, `capinfos`, `Npcap`, `clang`, `cmake` | Without `Npcap` + Npcap SDK, live capture fails on Windows; without `clang`, `cargo-fuzz` / ASan cannot compile; without `tshark`/`capinfos`, Section 18–20 golden tests cannot run natively on Windows. |
| **Disk Budget** | `C:\` ~24 GB free (HARD NO-WRITE); `D:\` ~123 GB free (`D:\tmp`, `D:\DEV Tools`, `D:\wsl`) | A full Rust workspace (`stable` + `nightly` + `miri` + `target/` with `debug=true` + `tshark` + Docker images) easily consumes 15–30 GB—enough to brick `C:\` if misplaced, comfortable inside `D:\` (123 GB free). |

### Physical Placement Architecture (`C:\` Zero-Touch Boundary)

```
C:\ (~24 GB free — PROTECTED)
  ├── Windows 11 OS + %USERPROFILE%\.wslconfig (tiny <1 KB config file only)
  └── ZERO caches, ZERO Rust targets, ZERO VHDX disks, ZERO npm/pip stores

D:\ (~123 GB free — ALL WORKLOADS)
  ├── D:\tmp\                      # Windows TEMP & TMP + wsl --export scratch
  ├── D:\DEV Tools\Rust\           # Windows rustc 1.97.1 MSVC (.rustup / .cargo)
  ├── D:\global-npm\               # Windows pnpm global bin
  ├── D:\cache\                    # pnpm-store, npm, pip, cargo-target (Windows)
  ├── D:\Docker\                   # Docker Desktop VHDX (moved from C:\AppData)
  ├── D:\wsl\
  │   ├── ext4.vhdx                # Ubuntu-22.04 rootfs (~/.rustup, ~/.cargo, ~/work/netchronos)
  │   ├── swap.vhdx                # WSL2 swapFile (redirected from C:\...\Temp\swap.vhdx)
  │   └── bzImage                  # (Optional) custom WSL2 kernel with CONFIG_NET_SCH_NETEM=y
  └── D:\WebDev PROJECTS\NETChronos\  # Spec/docs repo on Windows (NOT Rust build dir!)
```

---

## B. Environment Comparison Matrix

We evaluate the five viable development/benchmark environments against NetChronos's exact requirements (`libpcap` live capture, `ip netns`/`veth` test labs, `cargo-fuzz`, `Miri`, `loom`, `tshark` golden tests, `D:\`-only storage, and 4-week shipping velocity):

| Criterion | 1. Windows 11 Native (`msvc` + Npcap) | 2. **WSL2 `Ubuntu-22.04` on `D:\wsl` (RECOMMENDED)** | 3. Local VM (VirtualBox / VMware Player) | 4. Linux Dual-Boot (Ubuntu Bare Metal) | 5. Cheap Cloud VM (Hetzner / Oracle / AWS) |
|---|---|---|---|---|---|
| **Live Capture (`libpcap` / `AF_PACKET`)** | Requires installing Npcap + Npcap SDK (`C:\Windows\System32\Npcap` touches `C:\`); `AF_PACKET` unavailable | `CONFIG_PACKET=y` (`AF_PACKET`) + `libpcap-dev` work natively on `eth0`, `lo`, `veth` | Works on virtual NIC (`e1000`/`virtio`), no physical Wi-Fi monitor mode | Full hardware NIC + `AF_PACKET` + `TPACKET_V3` + real hardware clock | Virtualized `virtio-net` / ENA only; no physical LAN/Wi-Fi |
| **Virtual Lab (`ip netns` + `veth` + `netem`)** | **Impossible** (no Linux `netns`/`veth`/`tc`) | `ip netns` + `veth` work natively; `tc netem` needs custom `bzImage` or fault-injection fallback | Full Linux kernel (`tc netem` works out of box) | Full Linux kernel (`tc netem` + `ethtool` work out of box) | Full Linux kernel (`tc netem` works; risk locking yourself out of SSH if shaping `eth0`!) |
| **`cargo-fuzz` + `Miri` + `loom`** | `cargo-fuzz` (libFuzzer/ASan) lacks reliable Windows MSVC support; `clang` missing | First-class support (`apt install clang llvm` + `nightly` + `miri`) | First-class support | First-class support | First-class (slow on tiny 1–2 vCPU / 1 GB RAM instances) |
| **`C:\` Disk Impact** | Installs Npcap, LLVM/Clang, VS Build Tools updates, Wireshark onto `C:\` | **Zero `C:\` growth** once `BasePath`, `swapFile`, and `docker-desktop` are on `D:\` | VMDK/VDI lives on `D:\`, **but** wastes 20–40 GB duplicate OS + RAM overhead | **High Risk:** shrinking NTFS/repartitioning single laptop drive risks data loss mid-semester | Zero `C:\` impact; small disk (20–40 GB) |
| **Performance / Hypervisor Friction** | Native CPU, poor `fork`/process spawn speed for `cargo-nextest` | Near-native CPU & ext4 I/O; **hypervisor-native** alongside Docker Desktop | **Severe conflict:** Windows Hyper-V/WSL2 forces VirtualBox into slow **NEM ("green turtle")** fallback; VMware Player uses WHP with overhead | Native bare-metal speed + full hardware PMU (`perf` cycles/LLC misses) | **Noisy-neighbor timing jitter** (shared vCPU steal breaks microsecond claims) |
| **Cost (2026)** | \$0 | **\$0** | \$0 | \$0 | Hetzner CX22: ~€3.79–€4.49/mo (2 shared vCPU, 4 GB RAM, 40 GB NVMe); Oracle Always Free Ampere A1: \$0 (2 OCPU / 12 GB RAM, frequent out-of-capacity blocks); AWS `t4g.micro`: ~\$0.0084/hr (~\$6.13/mo, only 1 GB RAM — OOMs Rust LTO!) |
| **Verdict** | **Reject** as primary (keep only for pure-Rust portability tests if desired) | **ADOPT** as primary dev, test, fuzz, Miri, and demo environment | **Reject** (Hyper-V/WSL2 NEM conflict makes it strictly worse than WSL2) | **Defer** (optional post-v0.1.0 benchmark validation only; too risky during 4-week sprint) | **Optional secondary** (Hetzner CX22 €4–5/mo useful only for clean Linux `tc netem` / non-WSL2 `perf` smoke check, NOT for low-jitter timing claims) |

### Cloud VM Caveats (If Used for Secondary Validation)

- **AWS `t4g.micro` (1 GiB RAM):** Do **not** compile NetChronos (`axum` + `tokio` + `criterion` + LTO) on a 1 GiB RAM instance—`rustc` / `lld` will OOM immediately, and `t4g` burstable CPU credits throttle sustained packet-generation benchmarks.
- **Oracle Cloud Always Free Ampere A1 (2 OCPUs / 12 GB RAM, 200 GB block):** Great free ARM64 (`aarch64-unknown-linux-gnu`) test target if capacity is available in your home region, but ARM64 is not `x86_64` and `out of host capacity` errors are common.
- **Hetzner CX22 (~€3.79–€4.49/mo EU, 2 vCPUs / 4 GB RAM / 40 GB NVMe):** Best cheap Linux cloud sandbox if you ever need stock kernel `tc netem` + `perf` without compiling a custom WSL2 kernel. Always disclose shared vCPU steal and virtual NIC (`virtio-net`) in [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) Section 21 benchmark metadata—never compare virtualized cloud timing against bare-metal hardware numbers.

---

## C. WSL2 Kernel, Capture Capabilities, and the 9P Filesystem Bottleneck

### 1. WSL2 Default Kernel Feature Audit (`Microsoft/WSL2-Linux-Kernel`)

WSL2 runs a custom Microsoft-compiled Linux kernel (5.15.x or 6.6.y LTS on current Windows 11 `10.0.26300` builds) inside a lightweight Hyper-V utility VM, built from `Microsoft/config-wsl`. Its capture and lab capabilities diverge from standard Ubuntu bare-metal in critical ways:

| Kernel Feature / Subsystem | Default Status in WSL2 (`config-wsl`) | Impact on NetChronos | Verified Mitigation / Action |
|---|---|---|---|
| `CONFIG_PACKET` (`AF_PACKET`) | **Enabled (`=y`)** | `libpcap`, `tcpdump`, `tshark`, and `scapy` can capture raw Layer-2/Layer-3 frames inside WSL2 on `lo`, `eth0`, and `veth` pairs. | Works out of the box. |
| `CONFIG_VETH` & `CONFIG_NET_NS` | **Enabled (`=y` / default)** | `ip netns add` and `ip link add ... type veth` virtual test topologies work inside WSL2. | Works out of the box; remember `ip link set lo up` inside each new namespace and disable TSO/GSO (`ethtool -K ... tso off gso off`). |
| `CONFIG_NETFILTER` | **Enabled** | `iptables` / `nftables` work for namespace routing and probabilistic packet-drop rules. | Can simulate packet loss (`iptables -m statistic --mode random --probability 0.10 -j DROP`) even without `netem`! |
| **`CONFIG_NET_SCH_NETEM`** | **Disabled / Omitted by default** (5.15 & 6.6 `config-wsl`) | Running `sudo tc qdisc add dev ... root netem delay 50ms loss 10%` (`scripts/netem_loss.sh`) fails with `Error: Specified qdisc not found` / `modprobe: FATAL: Module sch_netem not found`. | **Verify first:** `zcat /proc/config.gz \| grep NETEM`. Fix either by (a) compiling a custom WSL2 kernel (`bzImage` saved to `D:\wsl\bzImage` via `.wslconfig` `kernel=D:\\wsl\\bzImage`) with `CONFIG_NET_SCHED=y` + `CONFIG_NET_SCH_NETEM=y`, or (b) deterministic test-harness / Scapy / `iptables` fault injection (ADR-D19-04). |
| **`CONFIG_PERF_EVENTS` & `perf`** | Enabled in kernel, **but** no matching `perf` binary in Ubuntu apt & Hyper-V limits hardware PMUs | `apt install linux-tools-generic` fails with a kernel-version mismatch wrapper error; hardware counters (`cycles`, `cache-misses`, `slots:u`) often fail with `sys_perf_event_open() returned 22 (Invalid argument)`. | Build `perf` matching your WSL2 tag from `microsoft/WSL2-Linux-Kernel/tools/perf`, set `sudo sysctl kernel.perf_event_paranoid=-1`, and sample using software clock events (`perf record -e cpu-clock` / `cargo flamegraph -- --freq 99`) or `samply` (`0.13.1`). |
| **`systemd` (`systemd=true`)** | Supported in `/etc/wsl.conf` (`[boot] systemd=true`) | Enables native service units if desired; adds ~1–2 s boot overhead and slight RAM usage. | **Do not assume** `systemd=true` grants hardware NIC access—WSL2 still sits behind Hyper-V virtualization. Enable only if a daemon requires it; NetChronos runs cleanly as a foreground CLI. |
| **Physical Wi-Fi / Promiscuous Mode / `networkingMode=mirrored`** | **Unavailable** behind Hyper-V vSwitch | Inside WSL2, `eth0` is virtual. You **cannot** enable Wi-Fi monitor mode or sniff unrelated LAN traffic on your ASUS Vivobook's wireless NIC. `networkingMode=mirrored` shares host IPs into WSL2 (helpful for VPNs, **but** complicates `ip netns`/custom routing isolation and alters raw socket scheduling). | Keep default NAT mode for isolated `veth`/`netns` labs. Use real pcap fixtures + `veth` traffic for dev/demo; only run Wireshark/Npcap on Windows host if you ever need raw physical Wi-Fi packets. |

### 2. Why Building Cargo on `/mnt/d` Over 9P Is 5–10x Slower Than `ext4` (`D:\wsl\ext4.vhdx`)

When WSL2 accesses `/mnt/d/WebDev PROJECTS/NETChronos`, every filesystem call crosses the **Plan 9 (9P) protocol bridge** between the Linux VM and the Windows host NTFS driver (DrvFs):
- **Metadata Latency Dominance:** While sequential reads over 9P achieve reasonable throughput, `cargo` and `rustc` issue **tens of thousands of tiny metadata operations** (`stat()`, `openat()`, `flock()`, directory enumerations, incremental `.rmeta`/`.rlib` writes, `git status` index scans, and `node_modules` tree walks). Each syscall incurs VM-to-Windows 9P RPC round-trip overhead plus Windows Defender real-time NTFS scanning.
- **Measured Effect:** Clean and incremental Cargo builds, `cargo-nextest` test discovery, and `git` operations commonly degrade **5–10x+** (turning a 15-second incremental build into 90–150+ seconds).
- **POSIX Breakage:** `/mnt/d` uses DrvFs semantics—Linux capabilities (`setcap cap_net_raw,cap_net_admin=eip`), Unix sockets, `mmap` coherence, and symlink permissions behave inconsistently or fail outright.

**Rule:** Keep **`~/work/netchronos`** inside WSL2's native `ext4` root filesystem (`D:\wsl\ext4.vhdx`). Open it from Windows VS Code using the **Remote - WSL** extension (`code .` from inside WSL2), which runs `rust-analyzer` and terminal processes natively on Linux `ext4`. Add a Windows Defender folder exclusion for `D:\wsl\` so real-time AV does not double-scan VHDX block I/O. Only keep documentation/planning files (like `about.md` and `research/`) on `D:\WebDev PROJECTS\NETChronos`, or mirror via `git push`/`pull`—never compile Rust directly inside `/mnt/d/...`.

### 3. Keeping `Ubuntu-22.04` Strictly on `D:\wsl` (Zero `C:\` Leakage)

Presence of `D:\wsl\ext4.vhdx` is necessary but **not sufficient** to guarantee `C:\` safety:
1. **Verify Active Registry Mapping:** Check `HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss` in PowerShell (read-only) to confirm `Ubuntu-22.04`'s `BasePath` actually points to `D:\wsl` and not an older Microsoft Store folder under `C:\Users\<user>\AppData\Local\Packages\CanonicalGroupLimited...`.
2. **Relocate If Still on `C:\`:**
   - On WSL `>= 2.3.11`: `wsl --shutdown`, then `wsl --manage Ubuntu-22.04 --move D:\wsl`.
   - On older WSL builds: `wsl --shutdown`, `wsl --export Ubuntu-22.04 D:\tmp\ubuntu.tar` (note: export tar to **`D:\tmp`**, never `C:\`!), `wsl --unregister Ubuntu-22.04`, then `wsl --import Ubuntu-22.04 D:\wsl D:\tmp\ubuntu.tar --version 2`, configure `[user] default=<your_user>` in `/etc/wsl.conf`, and delete `D:\tmp\ubuntu.tar`.
3. **Prevent `swap.vhdx` Spill on `C:\`:** By default, WSL2 creates `swap.vhdx` at `%USERPROFILE%\AppData\Local\Temp\swap.vhdx` (`C:\`)! Explicitly override `swapfile=D:\\wsl\\swap.vhdx` in `%USERPROFILE%\.wslconfig`.
4. **Prevent `docker-desktop` Spill on `C:\`:** Modern Docker Desktop stores its VM disk (`docker_data.vhdx` / `ext4.vhdx`, after merging legacy `docker-desktop-data`) under `%LOCALAPPDATA%\Docker\wsl\` on `C:\`. Move it immediately via **Docker Desktop → Settings → Resources → Advanced → Disk image location → `D:\Docker`**.
5. **Prevent `ext4.vhdx` Bloat:** Enable sparse VHD (`wsl --manage Ubuntu-22.04 --set-sparse true`) or run `cargo clean` + `sudo fstrim -av` inside WSL2 followed by `wsl --shutdown` and `Optimize-VHD -Path D:\wsl\ext4.vhdx -Mode Full` (if Hyper-V cmdlet is available) when `target/` artifacts accumulate.

---

## D. Linux Capture Permissions, Virtual Test Labs, and Capture Utilities

### 1. Least-Privilege Linux Capabilities (`setcap`)

Never run the full NetChronos server/query engine as `root` in daily development:
```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netchronos
```
- `CAP_NET_RAW` permits `AF_PACKET` raw sockets (what `libpcap` opens under the hood).
- `CAP_NET_ADMIN` permits setting promiscuous mode (`IFF_PROMISC`) and interface flags.
- **Two Gotchas:**
  1. Capabilities are stored as `security.capability` extended attributes (`xattr`) on the ELF file's **inode**—supported on WSL2 `ext4`, **broken** on `/mnt/d` 9P.
  2. Every `cargo build` writes a new binary/inode, wiping the capability! Automate re-application inside a `justfile` recipe (`just run-live`) rather than running `sudo` manually 30 times a day.

### 2. Virtual Test Lab Architecture (`ip netns` + `veth` + `ethtool` + `netem`/Fallback)

Testing live capture and incident detectors without polluting your host network or waiting on external traffic requires a deterministic loopback/`veth` lab inside WSL2:

```
┌───────────────────────────┐            ┌───────────────────────────┐
│   Namespace: nc_gen       │            │   Default WSL Namespace   │
│                           │   veth0    │                           │
│  Scapy / tcpreplay /      │ ═════════► │  veth1  (NetChronos live  │
│  Rust packet blaster      │  (10.99/24)│  captures on veth1 here)  │
└───────────────────────────┘            └───────────────────────────┘
```

**Critical Virtual-Lab Setup Rules:**
1. **Disable TSO/GSO on BOTH `veth` ends:** Linux `veth` pairs advertise TCP Segmentation Offload (TSO) and Generic Segmentation Offload (GSO) by default, passing unsegmented up-to-64 KB "super-packets" across namespaces! That corrupts MTU-realistic packet-size histograms, `payload_len`, and retransmission heuristics. Always run:
   ```bash
   sudo ethtool -K veth1 tx off rx off tso off gso off
   sudo ip netns exec nc_gen ethtool -K veth0 tx off rx off tso off gso off
   ```
2. **Bring Up Loopback Inside `nc_gen`:** `sudo ip netns exec nc_gen ip link set lo up` (otherwise local binds inside the generator namespace fail silently).
3. **Fault / Loss / Latency Injection (`tc netem` vs Fallback):**
   - *If using a custom WSL2 kernel (`CONFIG_NET_SCH_NETEM=y` on `D:\wsl\bzImage`):*
     `sudo tc qdisc add dev veth1 root netem delay 20ms 5ms loss 10%` works verbatim.
   - *On stock WSL2 kernel (no `CONFIG_NET_SCH_NETEM`):*
     Use `iptables` random packet drop inside `nc_gen` (`sudo ip netns exec nc_gen iptables -A OUTPUT -o veth0 -m statistic --mode random --probability 0.10 -j DROP`) for real live retransmission spikes, plus deterministic pcap-level timestamp jitter/drop rewriting in Python/Rust for reproducible replay tests!

### 3. Capture & Validation Utilities (`tshark`, `capinfos`, `editcap`, `scapy`)

- **`tshark` / `capinfos` / `editcap` (Ubuntu 22.04 `apt install tshark` -> Wireshark `3.6.2`):**
  - During `apt install tshark`, choose **Yes** to *"Should non-superusers be able to capture packets?"* (or run `sudo dpkg-reconfigure wireshark-common`), then `sudo usermod -aG wireshark $USER` + `newgrp wireshark`. Verify `/usr/bin/dumpcap` has `cap_net_admin,cap_net_raw=eip`.
  - Use `tshark -T fields` for Section 10/20 parser golden tests, `capinfos` for Day-1 packet count/duration checks, and `editcap` to slice/truncate fixtures (`snaplen` truncation edge cases!).
- **`scapy` (`python3-scapy` `2.4.x` in Jammy, or isolated `venv` inside `~/work/.venv`):**
  - **Strength:** Ideal for crafting malformed packets, 802.1Q VLAN tags, overlapping/truncated IPv4 fragments, DNS compression pointer loops, and scripted SYN floods (`scripts/gen_syn_flood.py`).
  - **Ceiling Warning:** Pure Python Scapy `sendp()` tops out around a few thousand packets/sec due to Python interpreter & per-packet syscall overhead. Never use Python Scapy to measure Section 21's *"sustained live capture rate with 0 ring drops"* knee! Use `tcpreplay --pps=...` / `--topspeed` (from `apt install tcpreplay`) or a small Rust `AF_PACKET` / UDP burst sender for 50k–500k+ pps stress tests.

---

## E. `D:\`-Safe Environment & Toolchain Configuration

### 1. Windows Host Environment (`D:\DEV Tools`, `D:\tmp`, `D:\cache`)

Keep Windows clean for host VS Code, browser UI preview, and optional Windows-side pure-Rust verification (never touching `C:\`):

| Variable / Setting | Value | Purpose |
|---|---|---|
| `TEMP` & `TMP` | `D:\tmp` | Redirects Windows compiler/linker/MSI/WSL temp files off `C:\Users\<user>\AppData\Local\Temp` |
| `RUSTUP_HOME` / `CARGO_HOME` | Keep under `D:\DEV Tools\Rust` (verify existing subfolder layout) | Ensures adding `nightly` (`rustup toolchain install nightly --profile minimal`) and `miri` never spills onto `%USERPROFILE%\.rustup` |
| `CARGO_TARGET_DIR` | `D:\cargo-target` | Keeps any Windows `msvc` test builds off `C:\` and out of project folders |
| `PNPM_HOME` | `D:\global-npm` (already observed) | Run `pnpm config set store-dir D:\cache\pnpm-store` so node package caches stay on `D:\` |
| `npm_config_cache` | `D:\cache\npm` | Redirects npm cache off `C:\AppData` |
| `PIP_CACHE_DIR` | `D:\cache\pip` | Redirects Python 3.11.9 pip cache off `C:\AppData` |

### 2. WSL2 Configuration (`%USERPROFILE%\.wslconfig` & `/etc/wsl.conf`)

Create/update `C:\Users\<YourUsername>\.wslconfig` (the tiny config file Windows reads at WSL boot; all virtual disks stay on `D:\`):

```ini
[wsl2]
memory=8GB
processors=8
swap=4GB
swapfile=D:\\wsl\\swap.vhdx
autoMemoryReclaim=gradual
nestedVirtualization=false
# Uncomment ONLY if you build a custom kernel for tc netem:
# kernel=D:\\wsl\\bzImage
```

*Rationale for `memory=8GB` on a 16 GB laptop:* Leaves 8 GB for Windows 11 + Chrome Web UI + VS Code host, while capping WSL2 so a runaway `lto = "fat"` link or huge memory-mapped segment test hits WSL2's `D:\wsl\swap.vhdx` instead of crashing the Windows desktop.

Inside `Ubuntu-22.04` (`/etc/wsl.conf`):
```ini
[boot]
systemd=false   # Keep false for fast boot & minimal RAM unless a service explicitly needs systemd

[automount]
enabled=true
options="metadata"
```

Inside `Ubuntu-22.04` (`~/.bashrc` / `~/.profile`):
- Install Linux `rustup` natively inside `ext4` (`~/.rustup`, `~/.cargo` — physically inside `D:\wsl\ext4.vhdx` on `D:\`!).
- Install Nightly + Miri inside WSL2 `ext4`:
  ```bash
  rustup toolchain install stable nightly --profile minimal
  rustup component add clippy rustfmt rust-src miri --toolchain nightly
  rustup component add clippy rustfmt --toolchain stable
  ```
- Install **Node 22 via `fnm` or NodeSource inside WSL2 `ext4`** (~150 MB inside `D:\wsl\ext4.vhdx`) + `corepack enable pnpm` (`PNPM_STORE_PATH=~/.local/share/pnpm/store`). This eliminates both Ubuntu's ancient `v12.22.9` `apt` Node AND the reverse-9P performance cliff of running Windows `pnpm` across `\\wsl.localhost\Ubuntu-22.04\...`!

### 3. `Cargo.toml` Profile Strategy for 16 GB RAM

Override `about.md` Section 18's unconditional `lto = "fat"` in workspace `Cargo.toml`:
```toml
[profile.release]
opt-level = 3
lto = "thin"          # Fast incremental release links; keeps peak RSS safe on 8 GB WSL2
codegen-units = 4
debug = "line-tables-only"  # Small symbols for samply/flamegraph without 500+ MB DWARF bloat

[profile.bench]
inherits = "release"
lto = "fat"           # Reserve heavy fat-LTO + single CGU strictly for final published benchmarks
codegen-units = 1
```

---

## F. Verified 2026 Tooling & Crate Recommendations

All crate/tool versions below were verified against crates.io / upstream sources on 2026-12-14:

| Tool / Crate | Verified Version (Late 2026) | Role in NetChronos | Specific Setup & Caveat on This Machine |
|---|---|---|---|
| **`rust-analyzer`** | Bundled via VS Code `rust-lang.rust-analyzer` | IDE diagnostics, macro expansion, type hints | Run via **VS Code Remote-WSL** inside `~/work/netchronos`. Never point Windows-side `rust-analyzer` at `\\wsl.localhost\...` UNC paths. Set `"rust-analyzer.check.command": "clippy"`. |
| **`clippy` + `rustfmt`** | Bundled with `rustc 1.97.1` / Linux `stable` | Lint gate (`-D warnings`) & formatting | Run `cargo clippy --workspace --all-targets -- -D warnings` in `just check`. |
| **`cargo-nextest`** | `0.9.152` (crates.io) | Fast process-isolated test runner | 2–3x faster than `cargo test` for multi-crate workspaces; enforces per-test timeouts on ring-buffer stress tests. **Caveat:** skips doctests, so run `cargo test --doc` separately. |
| **`samply`** | `0.13.1` (crates.io) | CPU sampling profiler -> Firefox Profiler UI | Calls `perf_event_open` directly without needing Ubuntu's broken `linux-tools` `perf` wrapper. Needs `sudo sysctl kernel.perf_event_paranoid=-1`. Falls back cleanly if hardware PMUs are hidden in WSL2, though call-stack fidelity should be verified on day 1. |
| **`cargo-flamegraph` (`flamegraph`)** | `0.6.15` (crates.io) | SVG flamegraphs via Linux `perf` | Wraps system `perf`, which **breaks on stock WSL2** unless `perf` is compiled from `microsoft/WSL2-Linux-Kernel/tools/perf` and called with software clock (`cargo flamegraph -- --freq 99`). Prefer `samply` first on WSL2. |
| **`just`** | `1.59.0` (crates.io) | Ergonomic command runner (`justfile`) | Automates build + `sudo setcap`, Miri subset runs, `loom` model checks, `tshark` golden diffs, and `veth` lab setup/teardown. |
| **`cargo-deny`** | `0.22.3` (crates.io) | Supply-chain, license & RustSec audit (`deny.toml`) | Enforces clean permissive licensing (MIT/Apache-2.0), catches CVEs (`advisories`), and bans accidental heavy/blocking crates from `nc-ring` / `nc-parse`. |
| **`criterion`** | `0.8.2` (crates.io) | Microbenchmarking (`cargo bench`) | Use standard `cargo bench` (`harness = false`). **Do NOT install `cargo-criterion` (`1.1.0`)**—unnecessary extra binary with historical IPC socket mismatch errors (`os error 10054`) across Criterion major bumps. |
| **`cargo-fuzz`** | `0.13.2` (crates.io) | libFuzzer coverage-guided fuzzing (`nc-parse`) | Requires `nightly` + `clang` + `llvm` inside WSL2 (`apt install clang llvm`). Do not attempt on Windows MSVC. |
| **`loom`** | `0.7.3` (crates.io) | Exhaustive concurrency model checker (`nc-ring`) | Always compile with `RUSTFLAGS="--cfg loom"` and **`--release`** (debug-mode `loom` permutation exploration is 10x+ slower). |
| **`pcap` / `pcap-file`** | `pcap 2.5.0` / `pcap-file 3.0.0` (crates.io) | Live `libpcap` bindings (`pcap`) & optional replay (`pcap-file`) | Note: `about.md` Section 8 recommends hand-rolling the tiny 24-byte classic `.pcap` global header + 16-byte packet header reader (great learning win, zero C deps!); keep `pcap-file 3.0.0` as an optional fixture/cross-check tool. |

---

## G. Workspace Isolation Rules for Miri, Loom, and Fuzzing

**The Core Trap:** Miri interprets Rust MIR inside an abstract machine and **cannot execute foreign C functions** (`error: unsupported operation: can't call foreign function 'pcap_...'`). If `nc-ring`, `nc-parse`, or `nc-store` depend transitively on `pcap` or `libc` FFI, `cargo +nightly miri test --workspace` fails immediately.

**Mandatory Crate Dependency Boundary (Refines [about.md Section 17](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L637-L677)):**
1. **`nc-ring`**, **`nc-parse`**, **`nc-flow`**, **`nc-store`**, **`nc-detect`**: **100% pure Rust (`no_std`-friendly core or `std`-only, zero FFI, zero `libpcap`)**.
   - `nc-ring` tests (including `unsafe` `UnsafeCell`/`MaybeUninit` SPSC ring) run cleanly under:
     ```bash
     MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test -p nc-ring -p nc-parse -p nc-store
     RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release
     ```
2. **`nc-capture`**: Isolates `pcap = { version = "2.5.0", optional = true }` behind a Cargo feature (`live-pcap`, enabled by default for Linux dev, disabled for replay-only static builds and Miri runs). Pure-Rust classic `.pcap` file replay lives inside `nc-capture` without `libpcap`.
3. **`fuzz/` (`cargo-fuzz 0.13.2`)**: Targets `nc-parse` (and `nc-store` block decoder!) directly as pure-Rust library crates so fuzz targets compile fast with ASan without linking `libpcap.so`.

---

## H. Packaging & Distribution Strategy (`musl`, `cross`, `cargo-zigbuild`)

### Why `x86_64-unknown-linux-musl` Fails Out of the Box with `libpcap`

1. `pcap` (`2.5.0`) wraps `pcap-sys`, which dynamically links the system `libpcap.so` via `pkg-config` / `-lpcap`. It **does not** ship a built-in pure-Rust `vendored` `libpcap-src` compiler.
2. Attempting `cargo build --target x86_64-unknown-linux-musl` or `cargo zigbuild --target x86_64-unknown-linux-musl` fails at link time (`library not found for -lpcap` or `undefined reference to pcap_...`) because your Linux system lacks a musl-compiled `libpcap.a` (and static `libpcap` drags in `libnl-3` / `libdbus` unless configured with `--disable-dbus --without-libnl`).

### Recommended Two-Artifact Release Strategy (`v0.1.0`)

| Target Artifact | Build Tooling | Includes Live Capture? | Binary Portability | Rationale |
|---|---|---|---|---|
| **1. `netchronos-linux-x86_64-gnu` (Full Release)** | Native `Ubuntu-22.04` WSL2 build (`glibc 2.35`) or **`cross`** (`Cross.toml` with `ghcr.io/cross-rs/x86_64-unknown-linux-musl` + source-built `libpcap.a`) | **Yes** (`libpcap` enabled) | Runs on Ubuntu 22.04+, Debian 12+, Fedora 36+, Arch (requires `libpcap0.8` installed on target) | Zero scope creep; Ubuntu 22.04's `glibc 2.35` is an ideal compatibility baseline without compiling `libpcap`+`libnl` statically unless needed. |
| **2. `netchronos-linux-x86_64-musl-replay` (Zero-Dep Static Binary)** | **`cargo-zigbuild` (`0.24.1`)** (`cargo zigbuild --release --target x86_64-unknown-linux-musl --no-default-features`) | No (Replay + Store + Query Server + Embedded Web UI) | **100% static**, runs on any Linux kernel / scratch / Alpine container | Because `nc-capture` feature-gates `pcap`, compiling without `live-pcap` eliminates all C sys dependencies—`cargo-zigbuild` produces a single static binary effortlessly! |

*(Note: Do **not** build a custom pure-Rust `AF_PACKET` (`TPACKET_V3`) replacement for `libpcap` in v1 just to force static `musl` live capture—keep `AF_PACKET` (`TPACKET_V3`) strictly in [about.md Section 27](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L972) Stretch Goal #7 so v0.1.0 ships on schedule.)*

---

## I. One-Command Docker Demo (`--net=host` vs Unprivileged Replay Container)

### Why `--net=host` + `CAP_NET_RAW` Fails as a Universal Demo

- On **Docker Desktop (Windows & macOS)**, containers run inside a hidden Linux utility VM. Even with Docker Desktop's opt-in host networking (`v4.29+`), `--net=host` attaches the container to the **Linux VM's virtual network interface**, **not** the user's physical Mac/Windows Wi-Fi or Ethernet NIC!
- Asking Hacker News / GitHub evaluators to run `--net=host --cap-add=NET_RAW --cap-add=NET_ADMIN` triggers immediate security skepticism and yields an empty interface on Mac/Windows laptops.

### Dual-Mode Container Strategy

1. **Default One-Command Evaluation Demo (Cross-Platform, Unprivileged, Zero Capabilities):**
   - Base image: `distroless/static` or `debian:bookworm-slim` running the pure-Rust `replay` binary (`USER 65532:65532`), bundling pre-built `web/` static assets and a curated ~5 MB `testdata/demo_syn_flood.pcap` + `demo_loss.pcap`.
   - Evaluator command (works identically on Windows, macOS, and Linux in <10 seconds):
     ```bash
     docker run --rm -p 8080:8080 ghcr.io/<user>/netchronos:v0.1.0
     ```
     Auto-replays the bundled incident capture into an ephemeral segment store and serves the interactive timeline UI at `http://localhost:8080`.
2. **Optional Linux Live-Capture Profile (`--profile live`, Linux hosts only):**
   ```bash
   docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
     ghcr.io/<user>/netchronos:v0.1.0 record -i eth0 --serve 0.0.0.0:8080
   ```
   Explicitly documented as Linux-native-host only.

*(Reminder for this specific laptop: verify Docker Desktop's disk image lives on `D:\Docker`, never `C:\Users\<user>\AppData\Local\Docker\wsl\`!)*

---

## J. Top 8 Likely Setup Failures on This Laptop & Exact Fixes

| # | Failure Mode | Root Cause on This Exact Machine | Exact Fix |
|---|---|---|---|
| **1** | `cargo build` / `git status` takes 5–10x longer; `setcap` fails with `Operation not permitted` | Running Cargo inside `/mnt/d/WebDev PROJECTS/NETChronos` crosses the 9P DrvFs bridge; NTFS lacks Linux capability xattrs. | Develop and compile strictly inside WSL2 `ext4` (`~/work/netchronos` on `D:\wsl\ext4.vhdx`); use `code .` (Remote-WSL) and add a Windows Defender exclusion for `D:\wsl\`. |
| **2** | `C:\` silently drops from 24 GB free to 0 GB during builds or Docker pulls | WSL2 defaults `swapFile` to `C:\Users\<user>\AppData\Local\Temp\swap.vhdx`, Docker Desktop defaults `docker_data.vhdx` to `C:\Users\<user>\AppData\Local\Docker\wsl\`, or `Ubuntu-22.04` registry `BasePath` points to `C:\`. | Verify registry `BasePath` -> `D:\wsl`; set `swapfile=D:\\wsl\\swap.vhdx` in `.wslconfig`; move Docker Desktop disk image to `D:\Docker`; set Windows `TEMP=D:\tmp`, `TMP=D:\tmp`. |
| **3** | `scripts/netem_loss.sh` fails: `Error: Specified qdisc not found` / `Module sch_netem not found` | Stock Microsoft WSL2 kernels (5.15 / 6.6) omit `CONFIG_NET_SCH_NETEM`. | Check `zcat /proc/config.gz \| grep NETEM`. Use `iptables -m statistic --mode random --probability 0.10 -j DROP` inside `nc_gen` (or deterministic pcap fault injection) by default; optionally compile custom WSL2 `bzImage` onto `D:\wsl\bzImage`. |
| **4** | `cargo fuzz` fails on Windows (`rustc 1.97.1-msvc`) or missing `clang` / ASan | `cargo-fuzz` + `libFuzzer` lacks MSVC support and `clang`/`cmake` are missing on Windows. | Run `cargo +nightly fuzz` exclusively inside WSL2 `Ubuntu-22.04` after `sudo apt install clang llvm build-essential pkg-config`. |
| **5** | `cargo +nightly miri test` crashes: `unsupported operation: can't call foreign function 'pcap_...'` | Miri is an MIR interpreter and cannot execute C `libpcap` FFI calls. | Strictly isolate `pcap` (`2.5.0`) behind an optional feature in `nc-capture`; run Miri only on pure-Rust crates (`nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`). |
| **6** | Live capture returns `Permission denied` immediately after rebuilding `netchronos` | `cargo build` replaces the ELF binary inode, clearing `cap_net_raw,cap_net_admin=eip`. | Never invoke `./target/.../netchronos record` directly—always use `just run-live`, which runs `cargo build` then `sudo setcap cap_net_raw,cap_net_admin=eip ...`. |
| **7** | `cargo flamegraph` fails: `linux-tools` missing or `perf_event_open() returned 22` | Ubuntu `linux-tools-generic` refuses to match Microsoft's WSL2 kernel string, and Hyper-V hides hardware PMU counters. | Use `samply` (`0.13.1`) with `sudo sysctl kernel.perf_event_paranoid=-1` or software-clock sampling (`--freq 99` / `-e cpu-clock` via `perf` built from `WSL2-Linux-Kernel/tools/perf`). |
| **8** | `lto = "fat"` release build OOMs WSL2 / thrashes `swap.vhdx` / causes `veth` jumbo frames | `fat` LTO + `debug = true` + Chrome + VS Code saturates 16 GB RAM; `veth` TSO/GSO batches 64 KB packets distorting tests. | Default to `lto = "thin"` + `debug = "line-tables-only"` (reserve `fat` for `[profile.bench]`), cap `.wslconfig` `memory=8GB`, and run `ethtool -K <veth> tx off rx off tso off gso off` in lab scripts. |

---

## K. Critical Audit & Challenges to `about.md` Section 18 (and Related Sections)

Reviewing [about.md Section 18](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L681-L725) against this exact machine and 2026 ecosystem facts exposes **8 specific flaws** that should be corrected before Day 1:

1. **Blind `curl https://sh.rustup.rs -sSf | sh` Without Verifying `Ubuntu-22.04` Is on `D:\wsl`:**  
   `about.md` assumes WSL2 automatically spares `C:\`. If `Ubuntu-22.04`'s registry `BasePath` still resolves to `%LOCALAPPDATA%\Packages\...` on `C:\`—or if `.wslconfig` `swapFile` still defaults to `C:\`—installing `rustup`, `nightly`, `miri`, `cargo-fuzz`, `tshark`, and `target/` artifacts will exhaust `C:\`'s remaining 24 GB. Furthermore, `about.md` ignores that Windows already hosts `rustc 1.97.1` on `D:\DEV Tools\Rust`. **Fix:** Gate WSL2 Rust installation behind registry/VHDX verification on `D:\wsl` and `.wslconfig` `swapfile=D:\\wsl\\swap.vhdx`.
2. **`sudo apt install -y ... nodejs npm` Installs EOL Node `v12.22.9` on Ubuntu 22.04:**  
   Ubuntu 22.04 (`jammy`) `apt` ships **Node.js `v12.22.9`** (released years ago, long EOL). Vite/TypeScript/Canvas2D/WebGPU toolchains will refuse to install or run on Node 12, and Windows already has `Node v22.20.0` + `pnpm` on `D:\global-npm`. **Fix:** Do **not** `apt install nodejs npm`. Install Node 22 + `pnpm` inside WSL2 `ext4` via `fnm` / NodeSource `setup_22.x` so `web/` and `crates/` live in one git tree on fast `ext4` without crossing `\\wsl.localhost` 9P.
3. **`sudo apt install` Is Missing Mandatory Build & Lab Packages (`build-essential`, `pkg-config`, `clang`, `llvm`, `ethtool`, `iproute2`, `tcpreplay`):**  
   `about.md` Section 18 omits C compiler/linker prerequisites (`build-essential`, `pkg-config`) needed by `pcap-sys` and `clang`/`llvm` required by `cargo-fuzz` (`0.13.2`), plus `ethtool` (needed to disable TSO/GSO on `veth` pairs) and `tcpreplay` (needed because Python `scapy` cannot generate 100k+ pps drop-knee load). It also omits `dpkg-reconfigure wireshark-common` + `usermod -aG wireshark $USER` for non-root `tshark`/`dumpcap`.
4. **`cargo install cargo-fuzz cargo-criterion` Is Partially Misplaced and Unnecessary (`cargo-criterion`):**  
   Section 18 installs `cargo-criterion` (`1.1.0`), yet [Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L807) explicitly specifies `Measure with Criterion (cargo bench) in release mode`. `cargo-criterion` is an optional IPC runner prone to protocol socket mismatches (`os error 10054`) when Criterion updates (`0.8.2`); plain `cargo bench` works out of the box with zero extra global binaries. Meanwhile, `cargo-fuzz` fails on Windows MSVC and must run strictly inside WSL2.
5. **Zero Warning About `/mnt/d` 9P Slowdown When Opening WSL2 From a Windows Repo:**  
   If you open a WSL2 terminal inside `d:\WebDev PROJECTS\NETChronos`, the working directory defaults to `/mnt/d/WebDev PROJECTS/NETChronos`—triggering the 5–10x 9P compile slowdown and breaking `setcap`. Section 18 (`mkdir netchronos && cd netchronos`) fails to state *"must be inside Linux `ext4` (`~`), never `/mnt/c` or `/mnt/d`."*
6. **`[profile.release]` (`lto = "fat"`, `codegen-units = 1`, `debug = true`) Punishes a 16 GB Laptop:**  
   Full fat LTO + full DWARF debug info (`debug = true`) on every `cargo build --release` or benchmark spike drives peak linker RAM high (risking WSL2 OOM/swap thrashing at 8 GB VM cap) and balloons `D:\wsl\ext4.vhdx`. Split `[profile.release]` (`lto = "thin"`, `debug = "line-tables-only"`) from `[profile.bench]` (`lto = "fat"`, `codegen-units = 1`).
7. **`scripts/netem_loss.sh` (`tc netem`) Assumes a Kernel Module Absent in Stock WSL2:**  
   [Section 17](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L671), [Section 18](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L719), and [Section 22](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L851) rely on `tc netem` without warning that `CONFIG_NET_SCH_NETEM` is omitted from Microsoft's default WSL2 kernel.
8. **Hybrid CPU (`i5-13420H` 4P+4E) & WSL2 Virtualization Omitted From Section 21 Benchmark Protocol:**  
   [Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L808) requires recording hardware and CPU model, and [Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L820) measures two-thread ring throughput and zero-drop pps knees. On an Intel i5-13420H inside WSL2, Linux scheduler migration between Performance cores (P-cores) and Efficiency cores (E-cores)—plus Hyper-V VM timer/interrupt virtualization—will skew unpinned Criterion/ring runs. Benchmark scripts must pin producer/consumer threads (`taskset`) and explicitly disclose WSL2 + hybrid CPU caveats.

---

## 5.1 Verify: Pre-Build Verification Protocol & Smoke Checks

*Note: None of the verification commands below were executed during this research pass; run them in sequence on Day 1 before writing NetChronos code.*

### Phase 1: Windows `C:\` Isolation & WSL2 Disk Checks (PowerShell, Read-Only First)
```powershell
# 1. Confirm Windows env vars point off C:\
$env:TEMP; $env:TMP; $env:CARGO_HOME; $env:RUSTUP_HOME; $env:PNPM_HOME

# 2. Confirm Ubuntu-22.04 registry BasePath points to D:\wsl (NOT C:\Users\...\AppData\Local\Packages)
Get-ChildItem HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss | ForEach-Object { Get-ItemProperty $_.PSPath } | Select-Object DistributionName, BasePath, Version

# 3. Check WSL distro state & .wslconfig
wsl -l -v
Get-Content "$env:USERPROFILE\.wslconfig" -ErrorAction SilentlyContinue
```
**Expected Pass Criteria:** `TEMP`/`TMP` = `D:\tmp`; `Ubuntu-22.04` `BasePath` = `D:\wsl`; `.wslconfig` specifies `swapfile=D:\\wsl\\swap.vhdx` and `memory=8GB`; Docker Desktop Settings → Resources → Disk image location points to `D:\Docker`.

### Phase 2: WSL2 `ext4` & Kernel Feature Checks (Inside `Ubuntu-22.04`)
```bash
# 1. Confirm working dir is native ext4 (NOT /mnt/d) and check disk headroom
mkdir -p ~/work && cd ~/work
df -Th .

# 2. Inspect running WSL2 kernel config flags
uname -r
zcat /proc/config.gz | grep -E "CONFIG_PACKET=|CONFIG_VETH=|CONFIG_NET_NS=|CONFIG_NETFILTER=|CONFIG_NET_SCH_NETEM=|CONFIG_PERF_EVENTS="

# 3. Verify toolchain & non-root capture setup
rustc --version
cargo +nightly miri --version
cargo nextest --version
clang --version
tshark --version
getcap /usr/bin/dumpcap
```
**Expected Pass Criteria:** `df -Th .` reports filesystem type `ext4` (not `9p`); `CONFIG_PACKET=y`, `CONFIG_VETH=y`, `CONFIG_NET_NS=y`, `CONFIG_PERF_EVENTS=y` appear; `getcap /usr/bin/dumpcap` returns `cap_net_admin,cap_net_raw=eip`. If `CONFIG_NET_SCH_NETEM` is absent/commented, apply ADR-D19-04 (`iptables` / pcap fault injection or optional custom `D:\wsl\bzImage`).

### Phase 3: Virtual Lab & Miri/Loom Smoke Checks (End of Day 1)
```bash
# 1. Create ephemeral veth lab & verify TSO/GSO disabled + capture works
sudo ip netns add nc_gen
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth0 netns nc_gen
sudo ip netns exec nc_gen ip link set lo up
sudo ip netns exec nc_gen ip addr add 10.99.0.1/24 dev veth0
sudo ip netns exec nc_gen ip link set veth0 up
sudo ip addr add 10.99.0.2/24 dev veth1
sudo ip link set veth1 up
sudo ethtool -K veth1 tx off rx off tso off gso off
sudo ip netns exec nc_gen ethtool -K veth0 tx off rx off tso off gso off
tshark -i veth1 -a duration:3   # Must run WITHOUT sudo

# 2. Verify pure-Rust isolation under Miri & Loom
MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test -p nc-ring -p nc-parse
RUSTFLAGS="--cfg loom" cargo test -p nc-ring --release
```

---

## 5.2 Red-Team: Adversarial Review of D19 Recommendations

1. **Attack:** *"Splitting Node `v22.20.0` (`D:\global-npm`) on Windows while keeping Rust crates in WSL2 `~/work/netchronos` (`ext4`) creates split-brain git/filesystem friction!"*  
   **Assessment:** Valid attack. Running Windows `pnpm` over `\\wsl.localhost\Ubuntu-22.04\home\...\work\netchronos\web` crosses the 9P server in reverse and causes slow `node_modules` installs and line-ending/symlink issues; conversely, maintaining two separate git clones invites drift.  
   **Fix Incorporated:** Keep **one** canonical Git repo in WSL2 `~/work/netchronos` (`ext4`) and install Node 22 + `pnpm` inside WSL2 `ext4` via `fnm` (~150 MB inside `D:\wsl\ext4.vhdx`). Use Windows `Node v22.20.0` / `pnpm` only for host projects outside WSL2, and access the live Web UI from Windows Chrome via `http://localhost:8080` (WSL2 localhost forwarding).

2. **Attack:** *"If `D:\wsl\ext4.vhdx` gets corrupted by an unclean Windows laptop sleep/power-off, you lose your entire project!"*  
   **Assessment:** High-severity risk—VHDX corruption after forced Windows shutdowns is a real WSL2 failure mode.  
   **Fix Incorporated:** Push commits daily to GitHub ([about.md Rule 4](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L998)), store checked-in small fixtures (`testdata/*.pcap`) in Git, and keep `justfile` + `Dockerfile` declarative so the entire WSL2 environment rebuilds reproducibly in <10 minutes. Never store unpushed code or multi-GB irreplaceable datasets exclusively inside `ext4.vhdx`.

3. **Attack:** *"WSL2 benchmarks on an i5-13420H behind Hyper-V have virtualized interrupt coalescing, no hardware PMU counters, and P/E-core migration—won't HN/senior engineers call those numbers invalid?"*  
   **Assessment:** Fair critique if numbers were presented as bare-metal NIC benchmarks.  
   **Fix Incorporated:** [about.md Section 21](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L808-L837) already mandates honest hardware/OS disclosure. Pin ring/benchmark threads to P-cores (`taskset`), measure parser/storage/query throughput primarily over in-memory/replay datasets (minimizing Hyper-V virtual NIC overhead), and explicitly label WSL2 virtualized caveats—optionally validating headline numbers on a €4.49/mo Hetzner VM or bare-metal Linux machine before launch if needed.

4. **Attack:** *"Why not just rewrite capture with pure-Rust `AF_PACKET` (`libc`) right away so `musl` static binaries and zero-C builds work cleanly for live capture too?"*  
   **Assessment:** Classic scope-creep trap ([about.md Section 26](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L955) rates scope creep **Highest** risk). Maintaining a correct `TPACKET_V3` ring-mapped `AF_PACKET` backend + BPF filter compiler in Week 1 risks derailing the 4-week timeline.  
   **Fix Incorporated:** Keep `libpcap` (`pcap 2.5.0`) for v0.1.0 live capture, ship `v0.1.0` full binaries as `x86_64-unknown-linux-gnu` (Ubuntu 22.04 glibc 2.35), and reserve pure-Rust `AF_PACKET` (`TPACKET_V3`) strictly for Stretch Goal #7.

---

## 5.3 ADRs: Architecture Decision Records

### ADR-D19-01: Primary Development Environment — WSL2 `Ubuntu-22.04` on Native `ext4` (`D:\wsl\ext4.vhdx`)
- **Status:** Accepted
- **Decision:** Run all Rust compilation, `libpcap` capture, `tshark` golden tests, `cargo-fuzz`, `Miri`, `loom`, and `ip netns`/`veth` labs inside WSL2 `Ubuntu-22.04` under `~/work/netchronos` (`ext4` inside `D:\wsl\ext4.vhdx`). Forbid building Cargo workspaces over `/mnt/d` (9P) and reject Windows MSVC + Npcap as the primary target.
- **Consequences:** Eliminates 5–10x 9P compile penalties, enables POSIX `setcap`/`clang`/`libfuzzer`/`netns`, and avoids installing Npcap/Clang/Wireshark onto `C:\`. Requires VS Code Remote-WSL (`code .`) and daily `git push` backup.

### ADR-D19-02: Strict `C:\` Zero-Touch Disk Isolation & Single-Repo Frontend Tooling
- **Status:** Accepted
- **Decision:** Enforce registry `BasePath = D:\wsl` for `Ubuntu-22.04`, set `swapfile=D:\\wsl\\swap.vhdx` and `memory=8GB` in `%USERPROFILE%\.wslconfig`, move `docker-desktop` VHDX to `D:\Docker`, set Windows `TEMP`/`TMP=D:\tmp`, and install Node 22 + `pnpm` inside WSL2 `ext4` via `fnm` rather than `apt install nodejs` (v12.22.9) or cross-9P Windows `pnpm`.
- **Consequences:** Protects `C:\`'s 24 GB free margin permanently while keeping `crates/` and `web/` in one atomic fast `ext4` git working tree.

### ADR-D19-03: Pure-Rust Workspace Isolation for Miri, Loom, Fuzzing & Standard `cargo bench`
- **Status:** Accepted
- **Decision:** Isolate `pcap` (`2.5.0`) behind an optional `live-pcap` feature solely inside `nc-capture`, keeping `nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, and `nc-detect` 100% pure Rust (zero C FFI). Standardize on `cargo-nextest` (`0.9.152`), `just` (`1.59.0`), `cargo-deny` (`0.22.3`), `samply` (`0.13.1`), `cargo-fuzz` (`0.13.2`), and `criterion` (`0.8.2`) via standard `cargo bench` (dropping `cargo-criterion`). Split `lto = "thin"` (`[profile.release]`) from `lto = "fat"` (`[profile.bench]`).
- **Consequences:** Miri (`-Zmiri-strict-provenance`) and `cargo-fuzz` run cleanly without hitting `libpcap` FFI errors or MSVC incompatibilities, and 16 GB RAM laptop builds avoid OOM/swap thrashing.

### ADR-D19-04: Network Fault Injection Without Mandatory Custom Kernel Compilation
- **Status:** Accepted
- **Decision:** Because stock WSL2 kernels omit `CONFIG_NET_SCH_NETEM`, make `iptables -m statistic --mode random --probability ... -j DROP` inside `nc_gen` (plus deterministic pcap timestamp/drop fixtures) the default Day-1 test/demo fault injector, with an optional documented recipe to compile a custom `WSL2-Linux-Kernel` `bzImage` onto `D:\wsl\bzImage` if true `tc netem` latency shaping is desired.
- **Consequences:** Unblocks Week 4 scenario demos on stock Windows 11 WSL2 setups while preserving deterministic reproducibility.

### ADR-D19-05: Dual-Artifact Linux Release Packaging (`gnu` Live + `musl` Static Replay)
- **Status:** Accepted
- **Decision:** Release `v0.1.0` full-featured binaries (`live` + `replay`) as `x86_64-unknown-linux-gnu` compiled on Ubuntu 22.04 (`glibc 2.35`) or `cross`, and ship a zero-C-dependency static `x86_64-unknown-linux-musl` `replay`-only binary compiled via `cargo-zigbuild` (`0.24.1`) with `--no-default-features`. Defer pure-Rust `AF_PACKET` (`TPACKET_V3`) to Stretch Goal #7.
- **Consequences:** Avoids brittle static `libpcap` + `libnl` musl build hacks during a 4-week sprint while still offering a true single-binary static executable for instant evaluation.

### ADR-D19-06: Unprivileged Cross-Platform Docker Replay Demo
- **Status:** Accepted
- **Decision:** Make the default `docker run --rm -p 8080:8080` demo image run unprivileged (`USER 65532:65532`) in `replay` mode over bundled `testdata/*.pcap` with zero `--net=host` and zero `CAP_NET_RAW`. Document `--net=host --cap-add=NET_RAW --cap-add=NET_ADMIN` strictly as an optional Linux-host-only live-capture profile.
- **Consequences:** Guarantees the 1-command Quick Start works identically on Windows Docker Desktop, macOS Docker Desktop, and Linux without exposing raw-socket privileges or failing silently inside a utility VM.
