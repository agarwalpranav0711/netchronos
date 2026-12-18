# Domain 14: Packet-Header Incident Detection

- **Domain:** D14 — Incident Detection (`nc-detect`, `nc-flow`, `nc-store` integration)
- **Priority:** P1 (Build-time reference)
- **Date:** 2026-12-14
- **Target Environment:** Intel Core i5-13420H, 16 GB RAM, WSL2 Ubuntu-22.04 (`D:\wsl`)
- **Reference Baseline:** [`about.md`](../about.md) Sections 10, 11, 13, 14, 19, 22
- **Framing Mandate:** NetChronos emits **heuristic incident markers** over headers-only telemetry (`snaplen = 128`); it is **not** an IDS/IPS, payload inspector, or threat-attribution engine.

---

## A. Executive Framing & Architectural Placement

### 1. Honest "Incident Marker" Semantics
A headers-only flight recorder cannot verify attacker intent, application errors inside encrypted TLS payloads, or off-path drops beyond the tap point. Calling detections **"incident markers"** (instead of "attacks" or "breaches") enforces three design constraints:

1. **Observable symptom over inferred intent:** Report *"Elevated half-open SYN rate with low handshake completion from 3 top sources"* rather than *"DDoS Attack Detected."*
2. **Confidence and tap-visibility qualifiers:** Every marker carries capture-mode metadata (`bidirectional` vs. `unidirectional_degraded`), denominator counts (e.g., total data bytes or SYNs observed), and the triggered rule's exact numeric threshold vs. observed value.
3. **Auditability in the timeline UI:** Clicking a red/amber marker in the browser scrubs to `[t_start, t_end]` at `1 ms` or `10 ms` resolution and displays the underlying counters and top offenders so a human engineer can immediately refute false positives (e.g., `rsync`, load-balancer health probes, or NAT gateways).

### 2. Where Detection Executes in the Pipeline
Per [`about.md`](../about.md) Section 7, the capture thread must never block or allocate, and `nc-detect` runs on the **writer thread** after zero-copy parsing (`nc-parse`) and flow-table updates (`nc-flow`):

```
Capture thread ──(SPSC ring)──► Writer thread:
                                  1. nc-parse: &[u8] -> PacketMeta (snaplen=128)
                                  2. nc-flow:  5-tuple state, RTT (Karn), retransmit flag/bytes
                                  3. 1 ms bucket accumulator + per-second window collector
                                  4. nc-detect:
                                       a) Fast 1 ms / 10 ms microburst check (O(1) peak vs local baseline)
                                       b) 1 s window evaluation (Median+MAD, CUSUM, ratios, entropy)
                                       c) IncidentMerger state machine -> IncidentLog
```

**Why writer-thread two-tier aggregation:**
- **`1 ms` / `10 ms` buckets** catch sub-second microbursts without running heavy statistics 1,000 times/second.
- **`1 s` evaluation ticks** run rolling `Median + MAD`, `CUSUM`, `SpaceSavingTopK`, and `Shannon entropy` at 1 Hz — negligible CPU (< 20 µs/sec on i5-13420H) while keeping all sliding buffers bounded and cache-resident.

---

## B. Primary Literature & Empirical Foundations

### 1. RFC 4987 — *TCP SYN Flooding Attacks and Common Mitigations* (Eddy, 2007)
RFC 4987 formalizes the mechanics of TCP three-way handshake resource exhaustion and how server-side defenses alter wire-visible headers:

- **TCB / Backlog Exhaustion (Sections 2.2, 3.2):** Each incoming `SYN` causes the server to allocate a partial Transmission Control Block (TCB) in the `SYN-RECEIVED` listen backlog and emit a `SYN-ACK`. When spoofed or unresponsive `SYN`s arrive faster than the backlog drains, legitimate clients are dropped silently or via queue overflow.
- **SYN-ACK Retransmission Timers (Section 3.3):** Standard stacks retransmit unanswered `SYN-ACK`s with exponential backoff across half-open lifetimes historically ranging from ~75 s to ~511 s (modern Linux `tcp_synack_retries = 5` spans ~63 s). On the wire, an unmitigated server under SYN flood emits repeated `SYN-ACK`s (`Seq` unchanged) for dead flows.
- **SYN Caches vs. SYN Cookies (Sections 3.4, 3.5):** Under **SYN cookies** (Bernstein & Schenk), the server allocates **zero TCB state** on `SYN` and encodes MSS/timestamp/hash inside the `SYN-ACK` Initial Sequence Number (ISN). Crucially for passive header monitors:
  1. A server in SYN-cookie fallback **does not retransmit `SYN-ACK`s** (no TCB or timer exists).
  2. Standard TCP options (Window Scale, SACK, Timestamps) are lost or degraded unless encoded in timestamp bits.
  3. Therefore, **absence of `SYN-ACK` retransmissions does NOT mean a SYN flood failed to hit the server**, and passive detectors cannot rely solely on `SYN-ACK` retry bursts.

### 2. Cloudflare Engineering Posts (`Gatebot`, `dosd`, `L4Drop` / eBPF / XDP)
Cloudflare's public engineering write-ups (*"L4Drop: XDP DDoS Mitigations"*, *"Meet Gatebot"*, *"A deep-dive into Cloudflare's autonomous edge DDoS protection"*) establish three architectural principles directly applicable to NetChronos:

1. **Out-of-path sampling decouples capture from analysis:** `L4Drop` enforces filters in XDP before kernel `sk_buff` allocation (>10 Mpps/core with ~10% CPU overhead at 8+ Mpps), while sampling headers into a perf ring buffer (`bpf_xdp_event_output`) for out-of-path analysis. NetChronos mimics this separation via its lock-free SPSC ring: the capture thread stays minimal while the writer thread runs flow/statistical analysis.
2. **Local fast loop (`dosd`) vs. macro loop (`Gatebot`):** Relying purely on centralized/coarse aggregation delays reaction to fast local bursts. Running localized per-node detection (`dosd`) at higher temporal resolution catches short, sharp attacks within seconds. NetChronos mirrors this with a `1 ms`/`10 ms` fast path for microbursts alongside a `1 s` statistical detector loop.
3. **Header-fingerprint generalization:** Edge DDoS detectors avoid tracking unbounded per-IP state during spoofed floods; instead they extract aggregate header anomalies (TCP flags, packet length uniformity, source/destination port concentration) and bounded heavy-hitter signatures.

### 3. Heavy-Tailed, Self-Similar Traffic — Why Packet Rates Are NOT Gaussian
Classic queueing theory assumed Poisson packet arrivals and Gaussian aggregates via the Central Limit Theorem (CLT). Two landmark papers proved this false for real IP networks:

- **Leland, Taqqu, Willinger & Wilson (1993/1994)** (*"On the Self-Similar Nature of Ethernet Traffic"*): Demonstrated on Bellcore Ethernet traces that traffic is **self-similar (fractal)** across milliseconds, seconds, minutes, and hours. Multiplexing more users does **not** smooth bursts into a flat Gaussian bell curve; variance decays far slower than $1/N$.
- **Paxson & Floyd (1994/1995)** (*"Wide-Area Traffic: The Failure of Poisson Modeling"*): Proved WAN TCP/telnet/FTP arrivals exhibit heavy-tailed interarrivals and session sizes, invalidating memoryless exponential assumptions.
- **Mathematical root cause (Infinite Variance / Generalized CLT):** File sizes and ON/OFF burst durations follow power-law / Pareto distributions $P(X > x) \sim x^{-\alpha}$ with $0 < \alpha < 2$, which have **infinite variance** ($\mathbb{E}[X^2] = \infty$). When summed, they violate the finite-variance precondition of the classical CLT and converge to **$\alpha$-stable Lévy distributions** with **Long-Range Dependence (LRD)** (hyperbolically decaying autocorrelations).
- **Direct implication for NetChronos:** Network packet/byte rates and RTT tails are **right-skewed, heavy-tailed, and zero-inflated** (for metrics like `RST/s` or `retransmits/s`). Computing Gaussian `mean + 3 * sigma` over a sliding window systematically breaks under real traffic.

---

## C. Packet-Header Signatures Across 8 Incident Classes

Every signature below assumes only NetChronos v1 parsed fields (`PacketMeta` + basic DNS header + `nc-flow` derived state), with explicit notes on tap visibility limits.

| # | Incident Class | Primary Header Signals | Derived Window Metrics | Visibility Limits & Ambiguities |
|---|---|---|---|---|
| **1** | **SYN Flood** (`RFC 4987`) | `TCP SYN=1, ACK=0`; small fixed `wire_len` (54–74 B); high distinct `(src_ip, src_port)` cardinality; optional `SYN-ACK` flood or lack of 3rd `ACK` | `syn_rate` (pkts/s); `syn_fin_rst_imbalance = (syn - fin - rst)`; `handshake_completion = ack_3way / syn_ack` (bidirectional only); `H(src_ip)` collapse (single host) or surge (spoofed /0) | One-way SPAN hides `SYN-ACK` or `ACK`; SYN cookies eliminate `SYN-ACK` retries; NAT concentrates legitimate `SYN`s behind 1 IP |
| **2** | **RST Storm** | Surge in `TCP RST=1` (both `RST` and `RST+ACK`); flat or dropping payload bytes | `rst_rate` (pkts/s); `rst_ratio = rst / max(tcp_pkts, 1)`; breakdown of `rst_after_syn` (closed port/reject) vs `rst_established` (mid-flow teardown) | Cannot distinguish malicious inline RST injection from kernel/firewall rate-limit rejects or Happy Eyeballs aborts without sequence/TTL forensics |
| **3** | **Retransmission / Loss Spike** | Data packet (`payload_len > 0`) with wraparound-safe `seq < max_seq_end`; DupACK clusters (`payload_len == 0`, repeated `ack` value) | **Byte-weighted retransmit ratio** `rtx_bytes / tcp_payload_bytes` + packet ratio `rtx_pkts / data_pkts`; DupACK rate | Reordering on ECMP paths looks like retransmission (`seq < max_seq_end`); spurious RTOs from jitter inflate counts identically to true queue loss without DSACK option parsing |
| **4** | **Latency Tail Spike** | Handshake RTT (`ts(SYN-ACK) - ts(SYN)`); data-to-ACK RTT matching `ack == seq + payload_len` (**Karn's rule**: exclude retransmitted segments) | Window `p95` and `p99` RTT vs rolling baseline `p50` (median); RTT growth slope before packet loss (bufferbloat) | Software libpcap timestamps add kernel scheduling jitter (~10–200 µs, higher in WSL2); low-traffic windows yield too few RTT samples (`N < 10`) |
| **5** | **Microburst** (`1–10 ms` queue fill) | Inter-packet gap `(ts_i - ts_{i-1})` collapses near NIC serialization spacing inside 1–10 ms; burst of back-to-back full-MTU frames (`wire_len ~ 1514`) | `peak_1ms_bytes` or `peak_10ms_bytes` vs local `1 s` per-ms average (`burst_factor = peak_1ms / mean_1ms_in_1s`); correlated RTT jump or localized tail drop | Completely invisible at `1 s` or `10 s` averages; on 1 Gbps, 1 ms = 125 KB (10 Gbps = 1.25 MB), easily overflowing shallow switch/veth buffers in < 2 ms |
| **6** | **Port Scan** (Horizontal vs. Vertical) | **Horizontal:** 1 `src_ip` -> many `dst_ip` on 1–3 `dst_port`s.<br>**Vertical:** 1 `src_ip` -> 1 `dst_ip` across many `dst_port`s.<br>Low `payload_len == 0`; high `SYN -> RST+ACK` or unanswered `SYN` | Distinct `dst_port` or `dst_ip` per `src_ip` in sliding window; failure ratio `(syn - completed) / syn`; sequential TRW likelihood ratio over probe outcomes | Slow scans (< 1 probe/sec) evade short 1–10 s windows; distributed bot scans defeat per-`src_ip` trackers; load-balancer health probes create tiny repeating `SYN->SYN-ACK->RST` cycles |
| **7** | **DNS Error / Timeout Burst** | UDP/TCP port `53`: `QR=1` with `RCODE=2 (SERVFAIL)`, `RCODE=3 (NXDOMAIN)`, `RCODE=5 (REFUSED)`. Timeouts: `QR=0` query `(src_ip, src_port, txid)` unmatched within `2000 ms`, or repeated identical `(txid, qname)` backoff retries | `dns_err_ratio = (servfail + nxdomain + refused) / max(dns_responses, 1)`; `dns_unmatched_ratio = unmatched_queries / max(dns_queries, 1)` | Requires `nc-parse` DNS flag extraction; DoH/DoT (port 443/853) traffic is invisible in headers-only mode; one-way taps cause 100% "unmatched" queries |
| **8** | **DNS / NTP UDP Amplification** | UDP `src_port == 53` or `123` (also `1900`, `11211`): asymmetric flow where ingress bytes/pkts vastly exceed egress requests; uniform ~468 B NTP `monlist` packet trains or fragmented IPv4 UDP (`MF=1` or `frag_offset > 0`) | Bandwidth Amplification Factor proxy: `bytes_from_srv_port / max(bytes_to_srv_port, 1)`; unsolicited response count (`resp_without_recent_req`); `avg_pkt_len` from `src_port=123` (`> 120 B` vs normal 76 B NTP v3/v4) | Legitimate DNSSEC `TXT`/`ANY` or large zone transfers can spike single responses; on a tap seeing only the victim side, outbound requests don't exist at all (ratio becomes `inf`, handled via unsolicited-response counter) |

### Deep-Dive Notes on Key Signatures
- **Horizontal vs. Vertical Port Scans & TRW (Jung, Paxson, Berger, Balakrishnan 2004):** Pure threshold counting (`distinct_ports > 50`) delays detection and misfires on busy NATs. Jung & Paxson's **Threshold Random Walk (TRW)** models each connection attempt from `src_ip` as a Bernoulli trial with probability $\theta_1$ (benign success rate, e.g., $0.8$) vs. $\theta_0$ (scanner success rate, e.g., $0.2$). The sequential log-likelihood ratio updates on each completed handshake ($+ \ln(\theta_1/\theta_0)$) vs. `RST+ACK`/timeout ($+ \ln((1-\theta_1)/(1-\theta_0))$), classifying single-source horizontal or vertical scanners within **4–5 failed probes**.
- **Microburst Physics:** On a 1 Gbps link (`125 KB/ms`) or 10 Gbps link (`1.25 MB/ms`), an incast from 10 senders dumping 64 KB each arrives in `< 1 ms` and overflows a 256 KB–1 MB switch port buffer before a `1 s` polling interval notices any utilization anomaly (a 5 ms full-rate burst adds only 0.5% to a 1 s average). NetChronos's `1 ms` bucket resolution (`about.md` Section 13) is uniquely positioned to catch this if inspected directly before rolling up to `1 s`.

---

## D. Statistical & Algorithmic Comparison of Detection Methods

### 1. Why Gaussian EWMA (`mean + n * sigma`) Breaks on Real Network Traffic
Suppose normal traffic in 1-second buckets averages `50 pps`, with occasional benign `rsync` / page-load bursts hitting `800 pps`, or `RST` counts are `[0, 0, 1, 0, 0, 2, 0, 0, 45]`:
1. **Zero-inflation collapse:** When quiet windows produce `0, 0, 0, 0`, EWMA variance $\sigma^2 \to 0$. The very next benign packet (`1 RST`) yields $z = (1 - 0)/0.01 = 100\sigma$ -> **instant false positive**.
2. **Masking by heavy tails (Breakdown point = 0%):** A single 2-second burst of `5,000 pps` inflates sample variance quadratically ($\sum (x_i - \mu)^2$). EWMA `mean` jumps and `sigma` explodes, **masking** a real `1,500 pps` attack that arrives 5 seconds later.
3. **Asymmetric non-normal tails:** Under Pareto/log-normal distributions, Chebyshev/Gaussian tail bounds ($P(|Z| > 3) \approx 0.27\%$) drastically underestimate benign extremes, causing continuous false alarms on normal `p99` RTT or byte-rate fluctuations.

### 2. Robust Alternatives & Trade-offs

| Method | Formula / Mechanism | Complexity (Writer Thread) | Handles Heavy Tails? | Handles Zero-Inflation? | Cold-Start / 10-Min Demo Fit | Best Use Case |
|---|---|---|---|---|---|---|
| **Static Threshold** | `x_t > K` | $O(1)$ time, $O(1)$ mem | No (ignores scale changes) | Yes (acts as min floor) | Excellent (zero warmup) | **Hard safety floors** (e.g., `SYN >= 100/s`, `RST >= 20/s`, `rtx_bytes >= 32 KB`) |
| **Gaussian EWMA + Z-score** | $\mu_t = \alpha x_t + (1-\alpha)\mu_{t-1}$; alert if $x_t > \mu + n\sigma$ | $O(1)$ time, $O(1)$ mem | **Fails** (0% breakdown point; masking & tail blowup) | **Fails** ($\sigma \to 0$ triggers on 1 pkt) | Poor on bursty traffic | **Do NOT use in v1** (replaces `about.md` §14 rule) |
| **Rolling Median + Scaled MAD** | $M = \text{median}(W)$, $\sigma_{\text{rob}} = \max(1.4826 \cdot \text{MAD}(W), \sigma_{\text{floor}})$; alert if $x_t > M + k \cdot \sigma_{\text{rob}}$ | $O(W \log W)$ per 1s tick (< 1.5 µs for $W=60$); $O(W)$ mem | **Yes** (50% breakdown point; immune to outliers) | **Yes** (via $\sigma_{\text{floor}}$ & min activity floor) | **Excellent** (calibrates in 5–15 s) | **Primary v1 baseline** for `SYN/s`, `RST/s`, `bytes/s`, `p99 RTT`, `microburst peak` |
| **Robust EWMA (Huber/Clipped)** | Update $\mu_t$ using $\text{clip}(x_t, M \pm c\sigma_{\text{rob}})$ | $O(1)$ update after MAD | **Yes** (prevents anomaly poisoning) | Yes (with floor) | Good | Smooth trend tracking alongside Median+MAD |
| **Non-parametric CUSUM** (Page 1954; Wang et al. 2002) | $S_t^+ = \max(0, S_{t-1}^+ + (x_t - \mu_0 - \kappa))$; alert if $S_t^+ > h$ | $O(1)$ time, $O(1)$ mem | **Yes** (no distribution shape assumed; accumulates persistent shift) | Yes (slack $\kappa$ absorbs small jitter) | **Excellent** (catches slow ramp & low-rate floods) | **Primary v1 sequential detector** for sustained `SYN - (FIN+RST)` imbalance & low-rate loss |
| **Seasonal Baselines** (Holt-Winters / Brutlag 2000; Hour-of-Day) | Triple exponential smoothing (level + trend + period $P = 24\text{ h}$ or $7\text{ d}$) | $O(1)$ time, $O(P)$ state | Moderate (requires robust error bands) | Moderate | **Impractical** (needs $\ge 2\text{–}3$ full cycles; useless on 10-min demo) | **Defer to v2/Stretch** (`about.md` §27 #10) |
| **Shannon Entropy** | $H(X) = -\sum_{i} p_i \log_2 p_i$, normalized $H_{\text{norm}} = H / \log_2 N_{\text{unique}}$ | $O(U)$ per 1s tick (bounded $U \le 1024$ via Space-Saving/HLL) | **Distribution-free** (detects structural concentration/dispersion) | **Breaks on tiny $N$** (must gate $N \ge 30$ pkts/s) | Good as **secondary corroboration / attribution signal** | Detecting port scans (`H(dst_port)` spikes) & single-source floods (`H(src_ip)` drops) |

### 3. Mathematical Details for v1 Implementations
- **MAD Normalization Constant (`1.4826`):** For a standard normal distribution, $\text{MAD} = \Phi^{-1}(3/4) \approx 0.67449\sigma$, so $\hat{\sigma}_{\text{MAD}} = 1 / 0.67449 \times \text{median}(|x_i - \text{median}(x)|) \approx 1.4826 \times \text{MAD}$. Adding a minimum scale floor $\sigma_{\text{floor}}$ prevents division-by-zero or zero-MAD blowups when >50% of quiet windows equal `0`.
- **Non-parametric CUSUM Normalization (`Wang, Zhang, Shin 2002`):** Normalize raw SYN surplus $\Delta_t = \text{SYN}_t - (\text{FIN}_t + \text{RST}_t)$ against smoothed total TCP rate $\bar{N}_t$ so the detector scales across 1 Mbps lab links and 1 Gbps links without re-tuning raw packet thresholds:
  $$z_t = \frac{\text{SYN}_t - \alpha_{\text{bal}}(\text{FIN}_t + \text{RST}_t)}{\max(\bar{N}_t, N_{\text{min}})}, \qquad S_t^+ = \max\bigl(0,\; S_{t-1}^+ + (z_t - \kappa)\bigr)$$
  With $\alpha_{\text{bal}} \approx 1.0$, slack $\kappa = 0.25$, and threshold $h = 1.5$, even a sustained low-rate flood where $\text{SYN}$ exceeds $\text{FIN}+\text{RST}$ by 40–50% of normal TCP rate triggers cleanly within 3–4 seconds without firing on brief legitimate fan-out bursts.
- **Shannon Entropy Guard:** Always gate entropy rules with `total_events_in_window >= 30` and track both raw $H(X)$ and unique count $U$. A sudden drop in $H(\text{src\_ip})$ *combined* with high `SYN` rate signals single-source flood/scan; a sudden surge in $U(\text{src\_ip})$ with $H_{\text{norm}}(\text{src\_ip}) \to 1.0$ signals spoofed-IP SYN flood (forcing `nc-flow` eviction).

---

## E. Challenging `about.md` Section 14 (Architectural Critique & Fixes)

[`about.md`](../about.md) Section 14 provides a solid conceptual starting point, but four specific rules in Section 14 will fail or mislead during real captures and demos if implemented verbatim:

### Challenge 1: `RST rate > baseline + n * sigma` & Gaussian EWMA
- **What `about.md` says:** *"Use an EWMA of mean and variance per metric to get an adaptive baseline"* and *"`RST rate > baseline + n * sigma` or a fixed floor."*
- **Why it breaks:** As established in Section B.3 and D.1, packet/RST rates are heavy-tailed and zero-inflated. In quiet periods `RST/s = 0` drives `sigma -> 0` (triggering false alarms on a single browser-aborted `RST`). Conversely, one real storm inflates `variance` in EWMA and causes baseline poisoning, blinding the detector to follow-up incidents.
- **Concrete Fix:** Replace Gaussian EWMA mean/variance with **Rolling Median + scaled MAD (`1.4826 * MAD`)** over a circular buffer of $W = 60$ non-incident `1 s` windows, enforcing an explicit minimum scale floor ($\sigma_{\text{floor}}$) and minimum absolute count floor (`RST >= 25/s`), and **freezing baseline updates** whenever an incident is `ACTIVE` or in `COOLDOWN`.

### Challenge 2: `SYN-ACK/ACK completion ratio < R` Breaks on One-Way SPANs and NAT
- **What `about.md` says:** *"In a 1 s window: `SYN count > K` and `SYN-ACK/ACK completion ratio < R`; offenders = top source IPs by SYN count."*
- **Why it breaks (3 failure modes):**
  1. **One-way SPAN / asymmetric routing:** On a unidirectional mirror port or asymmetric path where NetChronos sees ingress `SYN`s (or egress `SYN-ACK`s) without the reverse path, `ack_3way` or `syn_ack` is structurally **0** (`completion ratio = 0.0` permanently) -> constant false-positive SYN flood markers on healthy traffic!
  2. **Syntactic ambiguity in Section 14's ratio name:** "`SYN-ACK/ACK` ratio" mixes up directionality — normal established traffic sends thousands of data `ACK`s per `SYN-ACK`, so raw `ACK / SYN-ACK >> 1` even during a SYN flood if any background bulk download exists! Only **handshake-completion `ACK`s** (the 3rd packet of the 3-way handshake, tracked per flow in `nc-flow`, NOT raw TCP `ACK` flags!) measure completion.
  3. **NAT / CGNAT distortion:** Behind an enterprise NAT/CGNAT gateway, hundreds of legitimate clients share 1 source IP. Offender attribution by `SYN count` blindly blames the NAT gateway IP even if 98% of its connections complete normally.
- **Concrete Fix:**
  1. Track **per-flow handshake state transitions** in `nc-flow`: `syn_seen`, `syn_ack_seen`, `handshake_completed` (3rd `ACK` or first data packet observed in `SYN_RCVD` state).
  2. Auto-detect **capture asymmetry** per window: if `syn > 20 && syn_ack == 0` (or vice versa across the entire interface), classify capture visibility as `unidirectional_degraded`, suppress completion-ratio triggers, and fall back to **CUSUM on `SYN` rate + `SYN / (FIN + RST)` imbalance** (marking the incident with `confidence: low (one-way capture)`).
  3. Rank SYN-flood offenders by **uncompleted SYN surplus** (`uncompleted_syns_per_src`), not raw `SYN` count, so a high-volume NAT with 99% completion is excluded from the offender list.

### Challenge 3: Packet-Count vs. Byte-Weighted Retransmission Ratio
- **What `about.md` says:** *"`retransmits / data packets > threshold` in a window; offenders = flows with most retransmits."*
- **Why it breaks:**
  1. **Small-packet bias:** Retransmitting twenty 40-byte JSON/MQTT/keepalive probes out of 200 small packets yields a `10%` packet retransmit ratio while wasting `< 1 KB` of bandwidth; meanwhile, losing 10 full-MTU `1460 B` segments out of 500 mixed packets (`2%` packet ratio) causes massive TCP congestion-window collapse and stalls bulk goodput.
  2. **Denominator collapse:** On a quiet 1-second window with 4 data packets and 1 spurious retransmit/reordering, `1 / 4 = 25%` fires a critical loss incident!
- **Concrete Fix:** Compute **both** ratios and trigger primarily on **byte-weighted retransmission ratio** (`retransmit_payload_bytes / total_tcp_payload_bytes`), gated by minimum activity floors (`total_tcp_payload_bytes >= 32 KB` or `data_packets >= 50` in window). Report both metrics in the UI incident panel (`"8.4% payload bytes retransmitted (4.1% of data packets)"`) and note reordering/spurious-RTO caveats honestly.

### Challenge 4: Bucket State Gap Between Section 13 and Section 14
- **What `about.md` overlooks:** Section 13's `1 ms` bucket schema lists `packets, bytes, syn, syn_ack, rst, fin, retransmits, dns_errors, distinct_src, RTT histogram, drops`. It lacks:
  - `handshake_completed` (needed for SYN flood completion ratio without rescanning raw packets),
  - `retransmit_bytes` and `tcp_payload_bytes` (needed for byte-weighted loss),
  - `dns_queries` and `dns_timeouts` (needed for DNS error ratio & timeout bursts),
  - `udp_bytes_port53_in/out`, `udp_bytes_port123_in/out` (needed for amplification ratio), and
  - per-window **top offenders** (`SpaceSavingTopK`) which cannot be reconstructed from scalar bucket sums.
- **Concrete Fix:** Extend the `1 ms` / `1 s` aggregate struct with the missing 4–6 compact `u32`/`u64` counters (still fixed-size `Copy`, < 128 bytes/bucket) and maintain a rolling `1 s` `SpaceSavingTopK<IpAddr>` (fixed capacity $K=16$) in `nc-detect` for instant offender attribution.

---

## F. Legitimate-Traffic False Positives & Concrete Suppressors

| Legitimate Traffic Pattern | Why Naive Detectors Misfire | Header-Level Distinguishing Signature | Concrete v1 Suppressor Rule |
|---|---|---|---|
| **HTTP/2 & Browser Connection Fan-Out** | Opening 6–32 parallel connections (or preconnects across CDN shards) creates sudden `SYN` bursts; HTTP/2 `RST_STREAM` happens inside TLS, though tab closes also send TCP `RST` | Almost all `SYN`s receive `SYN-ACK` and complete handshake within 1 RTT; steady `PSH+ACK` payload flows immediately follow | Gate SYN-flood detector on **both** `uncompleted_syn_ratio > 0.50` (when bidirectional) **and** `uncompleted_syns >= 100/s` (or `SYN >> (FIN+RST)` sustained for $\ge 2\text{ s}$) |
| **`rsync` / Backups / Git Clones** | High sustained throughput, TCP slow-start microbursts filling `1–10 ms` queues, occasional single tail drops | High mean `wire_len` (`> 1000 B`), balanced bidirectional `ACK` progression, `rtx_byte_ratio < 0.03`, moderate stable RTT | Microburst detector uses **informational/warn** severity unless correlated with `rtx_byte_ratio > 0.05` or `p99_rtt > 3x baseline`; exclude smooth high-goodput flows (`rtx < 2%`) from congestion alerts |
| **Health Check Probes** (K8s `livenessProbe`, HAProxy/NLB TCP checks) | Periodic TCP connect checks open `SYN -> SYN-ACK -> ACK -> RST` (or `RST` right after `SYN-ACK`) every 2–10 s, mimicking mini RST storms or port probes | Strictly periodic cadence, tiny fixed `1–4` probes per check, targeting 1–2 known service ports, `RST` rate `< 10/s` | Enforce minimum absolute count floors (`rst_count >= 25/s` AND `rst_ratio > 0.15`), plus **2 consecutive `1 s` windows** (`2 s` min duration) so periodic single-probe ticks never trigger |
| **NAT / CGNAT Gateways** | Hundreds of users share 1 `src_ip`, inflating per-IP `SYN/s`, concurrent flow count, and total `RST`s | High `src_port` diversity **with high completion ratio** (`> 80%`) and normal bidirectional data transfer across common ports (`80, 443, 53`) | **Never** flag a single `src_ip` as a SYN-flooder or scanner by raw `SYN` count alone; rank offenders by `uncompleted_syn` or TRW failure score (`failed_probes - 3 * succeeded_flows`) |
| **Happy Eyeballs (`RFC 8305`) RSTs** | Dual-stack clients race IPv6 and IPv4 `SYN`s ~250 ms apart and immediately send `RST` on the losing connection (often right after `SYN-ACK` arrives) | `RST`s occur immediately after `SYN-ACK` with `payload_len == 0` on one IP family while the peer IP family completes a full connection from the same client | Exclude `RST`s occurring on connections where `payload_bytes == 0` when the rate stays below `25 RST/s`; distinguish pre-data `RST`s from mid-stream `RST`s in established connections (`payload_bytes > 0`) |

---

## G. Operational State Machine: Warmup, Hysteresis, Duration & Merging

To prevent flapping markers (a 10 s flood emitting 10 separate 1-second incidents) and baseline poisoning, every detector wraps its scalar/ratio rule inside a unified **5-state Schmitt-trigger state machine**:

```
   [WARMUP] ──(N >= N_warmup)──► [NORMAL] ──(val > T_enter for M_enter windows)──► [ACTIVE]
                                    ▲                                                 │
                                    │                                       (val < T_exit)
                             (cooldown == 0)                                          ▼
                                    └──────────(re-triggers: val >= T_exit)────── [COOLDOWN]
```

### 1. Baseline Warmup (Solving the 30-Second Demo Conflict!)
- **Problem:** Production anomaly systems warm up for 5–60 minutes. However, NetChronos's flagship demo (`about.md` Section 22) runs a **30-second live capture** where normal traffic runs for **0–5 s** and the flood starts at **t = 5 s**! A 30 s warmup would completely miss the demo incident!
- **Design Solution (`Fast Dual-Phase Warmup`):**
  1. **Live/Replay Warmup = 5 seconds (5 non-empty `1 s` windows):** Collect initial `RollingRobustStats` over seconds `0..5`.
  2. **Fallback Hard Floors During Warmup (`t < 5 s`):** Adaptive MAD baselines are inactive during `0..5 s`, **but** extreme absolute safety floors (e.g., `SYN > 500/s` with `< 20%` completion, or `rtx_byte_ratio > 0.25` with `>= 64 KB`) still fire immediately marked `baseline_mode = "warmup_floor"`.
  3. **Post-Warmup (`t >= 5 s`):** Adaptive `Median + k * MAD_scaled` engages immediately using the 5–60 available windows (`W_max = 60`).

### 2. Hysteresis, Minimum Duration, Cooldown & Baseline Freeze
- **Minimum Duration (`M_enter`):** Require **`M_enter = 2` consecutive `1 s` windows** above `T_enter` before transitioning `NORMAL -> ACTIVE` (backdating `start_ts` to the **first** of those 2 windows so the timeline marker aligns precisely with incident onset!). *Exception:* `1–10 ms` microbursts trigger on a **single 1 s evaluation tick** if `peak_10ms_bytes` exceeds `T_enter` for `>= 2` consecutive `10 ms` sub-windows or `1` catastrophic `1 ms` spike.
- **Hysteresis (`T_enter > T_exit`):** Example: enter at `Median + 6 * σ_rob` (and ratio `> 0.10`), remain active until metric drops below `Median + 2.5 * σ_rob` (and ratio `< 0.04`).
- **Cooldown & Incident Merging (`T_cooldown = 4 s`):** When the metric drops below `T_exit`, enter `COOLDOWN` for 4 seconds instead of closing immediately. If traffic spikes back above `T_exit` within 4 s (e.g., an attacker pausing or TCP RTO backoff gap), transition back to `ACTIVE` and keep extending the **same** `IncidentMarker` (`end_ts`, `peak_val`, merged `SpaceSavingTopK` offenders). A 10-second flood with brief 1–2 s dips emits **1 clean incident**.
- **Baseline Freeze:** While a detector is in `PENDING` (2nd window check), `ACTIVE`, or `COOLDOWN`, **do NOT push window values into `RollingRobustStats` or update CUSUM $\mu_0$**. Update baselines only in `NORMAL` state (and optionally Winsorize values exceeding `Median + 4 * σ_rob` during `NORMAL`).

---

## H. Recommended v1 Detectors, Data Structures & Concrete Parameters

### 1. Scope Split: v1 Must-Have vs. v1.5 / Stretch
Following [`about.md`](../about.md) Sections 14, 19, and 27:
- **v1 Core Detectors (Ship First):**
  1. `SynFlood` (uncompleted SYN + CUSUM surplus)
  2. `RstStorm` (Median+MAD + hard floor)
  3. `RetransmitSpike` (byte-weighted + packet-ratio)
  4. `LatencyTailSpike` (`p99` RTT vs rolling median `p50`)
  5. `Microburst` (`1 ms` / `10 ms` peak-to-mean burst ratio)
- **v1.5 / Stretch (Implement only after core v1 + benchmarks ship):**
  6. `PortScan` (TRW / bounded distinct-port sketch per source)
  7. `DnsErrorTimeoutBurst` (`SERVFAIL`/`NXDOMAIN`/`REFUSED` + unmatched query tracker)
  8. `UdpAmplification` (`src_port 53/123` asymmetry + unsolicited responses)

### 2. Concrete v1 Parameter Table (Starting Defaults, Calibrated for 10 Mbps–1 Gbps Lab/LAN)

| Detector | Window / Granularity | `T_enter` (Rule + Floor) | `T_exit` (Hysteresis) | `M_enter` | Cooldown | Severity Rules | Top Offender Key |
|---|---|---|---|---|---|---|---|
| **`SynFlood`** | `1 s` | **(Bidirectional):** `uncompleted_syn >= 100/s` AND `completion_ratio < 0.35` AND (`CUSUM S+ > 1.5` OR `syn > Med + 6*MAD_s`).<br>**(One-way degraded):** `syn >= 200/s` AND `CUSUM S+ > 2.0` | `uncompleted_syn < 40/s` OR `completion_ratio > 0.60` | `2 s` | `4 s` | **Warn:** `100–500/s`<br>**Crit:** `> 500/s` or `completion < 0.10` | `src_ip` by uncompleted SYN (`SpaceSavingTopK`) |
| **`RstStorm`** | `1 s` | `rst >= 25/s` AND `rst / max(tcp_pkts,1) > 0.15` AND `rst > Med + 6*max(MAD_s, 5.0)` | `rst < 12/s` OR `rst < Med + 2.5*max(MAD_s, 5.0)` | `2 s` | `4 s` | **Warn:** `25–150/s`<br>**Crit:** `> 150/s` or `rst_ratio > 0.40` | `src_ip` / `dst_ip` emitting RSTs |
| **`RetransmitSpike`** | `1 s` | `tcp_payload_bytes >= 32 KB` (or `data_pkts >= 50`) AND (`rtx_byte_ratio > 0.05` OR `rtx_pkt_ratio > 0.08`) AND `rtx_bytes > Med + 5*max(MAD_s, 2048)` | `rtx_byte_ratio < 0.025` AND `rtx_pkt_ratio < 0.04` | `2 s` | `4 s` | **Warn:** `5–15%` bytes<br>**Crit:** `> 15%` bytes | 5-tuple flows by `retransmit_bytes` |
| **`LatencyTailSpike`** | `1 s` | `rtt_samples >= 10` AND `p99_rtt_us > max(3.0 * baseline_p50_us, baseline_p50_us + 20_000)` (min +20 ms delta) | `p99_rtt_us < 1.8 * baseline_p50_us` | `2 s` | `4 s` | **Warn:** `3x–6x` baseline<br>**Crit:** `> 6x` or `> 250 ms` | Flows with max `p99` RTT |
| **`Microburst`** | `1 ms` & `10 ms` inside `1 s` | `peak_10ms_bytes >= 256 KB` AND `peak_10ms_bytes > 8.0 * mean_10ms_in_1s` (or `peak_1ms_bytes >= 64 KB` AND `> 12.0 * mean_1ms_in_1s`) | Next `1 s` window shows no `10 ms`/`1 ms` exceedance | `1` tick (`>= 2` sub-ms/10ms spikes or single extreme 1ms) | `2 s` | **Info:** isolated spike<br>**Warn:** `> 10x` + RTT bump<br>**Crit:** `> 15x` + drops/rtx | Top flow / `dst_port` inside peak 10 ms |
| **`PortScan`** *(v1.5)* | `5 s` sliding | Per `src_ip`: `TRW_llr <= ln(0.01)` (~4–6 failed probes) OR (`distinct_dst_ports >= 15` [vertical] / `distinct_dst_ips >= 15` [horizontal] with `fail_ratio > 0.70`) | No new failed probes from `src_ip` for `5 s` | `1` (after TRW threshold) | `5 s` | **Warn:** `15–50` targets<br>**Crit:** `> 50` targets | Scanning `src_ip` + scan mode |
| **`DnsErrorTimeout`** *(v1.5)* | `1 s` | `dns_events >= 20/s` AND (`(servfail + nxdomain + refused)/dns_resp > 0.25` OR `unmatched_dns_2s / dns_queries > 0.30`) | Error/timeout ratio `< 0.10` | `2 s` | `4 s` | **Warn:** `25–50%`<br>**Crit:** `> 50%` | Client `src_ip` / resolver `dst_ip` |
| **`UdpAmplification`** *(v1.5)* | `1 s` | `udp_srv_bytes (src 53/123) >= 64 KB/s` AND (`bytes_in / max(bytes_out,1) > 10.0` OR `unsolicited_udp_resp >= 50/s`) | Ratio `< 4.0` and `< 20 KB/s` | `2 s` | `4 s` | **Warn:** `10x–30x`<br>**Crit:** `> 30x` or `> 1 MB/s` | Amplifier `src_ip` (`src_port 53/123`) |

*Note:* `MAD_s = 1.4826 * MAD`. All thresholds should live in a small `DetectorConfig` struct with CLI/TOML override flags so users can tighten or relax thresholds for 100 KB/s vs. 100 MB/s replays without recompiling.

### 3. Minimal Zero-Allocation-Hot-Path Rust Data Structures (`nc-detect`)
```rust
/// Fixed-capacity rolling Median + MAD (W = 60 seconds, stack-allocated).
pub struct RollingRobustStats {
    ring: [f64; 60],
    scratch: [f64; 60],
    len: usize,
    head: usize,
}

impl RollingRobustStats {
    /// Returns (median, scaled_mad = 1.4826 * MAD). Runs once per 1s tick (~1.2 us).
    pub fn median_and_mad(&mut self) -> Option<(f64, f64)> {
        if self.len < 5 { return None; } // fast warmup guard
        self.scratch[..self.len].copy_from_slice(&self.ring[..self.len]);
        let s = &mut self.scratch[..self.len];
        s.sort_unstable_by(|a, b| a.total_cmp(b));
        let med = if self.len % 2 == 1 {
            s[self.len / 2]
        } else {
            0.5 * (s[self.len / 2 - 1] + s[self.len / 2])
        };
        for x in s.iter_mut() { *x = (*x - med).abs(); }
        s.sort_unstable_by(|a, b| a.total_cmp(b));
        let mad = if self.len % 2 == 1 {
            s[self.len / 2]
        } else {
            0.5 * (s[self.len / 2 - 1] + s[self.len / 2])
        };
        Some((med, 1.4826 * mad))
    }
}
```
- **Bounded Offender Attribution (`SpaceSavingTopK`):** Fixed array of `K = 16` `(u32 key, u64 count, u64 err)` slots per active window. Under a spoofed `/0` SYN flood sending 100k unique `src_ip`s/sec, memory remains strictly **320 bytes** with zero heap allocations!
- **Timestamped `IncidentMarker` Record (emitted to `IncidentLog` & `/api/incidents`):**
  - `id: u64`, `kind: IncidentKind`, `severity: Severity`, `start_ts_us: u64`, `end_ts_us: u64`, `peak_ts_us: u64`, `peak_value: f64`, `threshold_value: f64`, `baseline_median: f64`, `capture_mode: CaptureVisibility` (`Bidirectional | UnidirectionalDegraded | WarmupFloor`), `offenders: [(u32, u64); 5]`, `summary: String` (formatted only on emit/query, never per packet).

---

## I. Hardware/OS Validation Plan (WSL2 Ubuntu-22.04) & Public PCAPs

### 1. Critical WSL2 Environment Reality (`D:\wsl`)
On default Microsoft WSL2 kernels (`Ubuntu-22.04`), **`CONFIG_NET_SCH_NETEM` is disabled out of the box**. Running `sudo tc qdisc add dev lo root netem loss 10%` fails with:
> `Error: Specified qdisc not found.`

Therefore, NetChronos **must not assume `tc netem` works on stock WSL2**. Design a two-tier validation harness:

1. **Tier 1 — Zero-Kernel-Build WSL2 Fallback (Primary for CI & stock WSL2):**
   - **Offline PCAP Perturbation (`scripts/inject_netem_pcap.py`):** Reads a clean baseline `.pcap` via `scapy` and deterministically synthesizes:
     - *Retransmission storm:* Drops 10–15% of data segments and duplicates TCP segments 200 ms later with realistic seq numbers (`10 s` burst inside a `30 s` trace).
     - *Latency tail spike:* Adds Pareto/log-normal jitter (`+50..400 ms` to 10% of ACKs/SYN-ACKs) preserving causal ordering.
     - *Microburst:* Compresses 200 full-MTU packets into a `4 ms` window inside an otherwise calm `100 pps` stream.
   - **Live Userspace Loss/Delay Proxy (`scripts/lab_proxy.py`):** Asyncio TCP/UDP relay listening on `127.0.0.1:9001` -> forwarding to `127.0.0.1:9002` that injects configurable packet-read delay jitter (`+100 ms` tail) or drops/resets connections on a timer so **live capture on `lo`** produces real OS kernel retransmissions and RTT spikes without `sch_netem`!
2. **Tier 2 — Native `tc netem` + `ip netns` + `veth` (Custom WSL2 Kernel or Native Linux):**
   - Verify first via `zcat /proc/config.gz | grep CONFIG_NET_SCH_NETEM` (or `sudo modprobe sch_netem`).
   - If present (or after building `microsoft/WSL2-Linux-Kernel` with `CONFIG_NET_SCH_NETEM=y` and `CONFIG_VETH=y`), create isolated namespaces (`nc-cli` <-> `nc-srv` over `veth0`/`veth1`) and inject `tc qdisc add dev veth1 root netem delay 80ms 40ms distribution pareto loss 10%`.

### 2. Validation Matrix & Public PCAP Suite

| Test Dataset / Scenario | Source | Ground Truth Expected | Pass Assertion |
|---|---|---|---|
| **Baseline Calm HTTP/2 + `rsync`** | Self-captured `127.0.0.1` HTTP/2 + `dd`/`rsync` transfer (60 s) | **0** `SynFlood`, `RstStorm`, `RetransmitSpike` markers | `0` Critical/Warn false positives across full 60 s |
| **NAT + Health Probes + Happy Eyeballs** | Synthetic dual-stack / NAT replay with 2s probes & 250ms IPv6/IPv4 race RSTs | **0** false-positive markers | `0` false positives |
| **Demo Scripted SYN Flood** (`scripts/gen_syn_flood.py`) | 5 s calm -> 10 s `scapy` flood (`300 SYN/s` to `127.0.0.1:8080`) -> 15 s calm | **1** merged `SynFlood` marker | `count == 1`, `start_ts` within `5s ± 1s`, `end_ts` within `15s ± 1s` |
| **One-Way SPAN Degraded Test** | Strip all server->client (`src_port == 8080`) packets from calm trace & flood trace | Calm: **0** false floods! Flood: **1** marker tagged `UnidirectionalDegraded` | Proves Challenge 2 fix works on asymmetric taps |
| **Public Spoofed SYN Flood** | `StopDDoS/packet-captures` (`pkt.TCP.synflood.spoofed.pcap`) + Wireshark SampleCaptures | `SynFlood` detected; flow-table memory bounded (`<= cap`) | Zero panics, bounded RSS, incident emitted |
| **Real Backbone Noise** | **MAWI / MAWILab** 15-min trace slice (or **CAIDA** header trace) | Baseline heavy-tailed noise without constant Z-score flapping | Alert rate aligns with MAWILab labels; no OOM |
| **Loss / Latency / Microburst** | `lab_proxy.py` or `tc netem` (`10%` loss, `+150 ms` tail) + 4 ms synthetic burst | `RetransmitSpike`, `LatencyTailSpike`, `Microburst` markers | All 3 markers detected in expected windows |

---

## J. Strict Isolated-Lab Safety & Operational Ethics

Generating raw packets (`scapy`, `hping3`) on university Wi-Fi, residential ISPs, or corporate networks violates Acceptable Use Policies and triggers automated abuse bans or NAC port shutdowns. **Every traffic generator script in NetChronos MUST enforce hard runtime guardrails:**

1. **Loopback / Private-Lab IP Allowlist (Hard Fail):** `scripts/gen_syn_flood.py` and `scripts/gen_scan.py` must inspect `--dst-ip` before crafting any packet and **abort immediately with exit code 1** unless `--dst-ip` is in `127.0.0.0/8` or an isolated RFC 2544 lab subnet (`198.18.0.0/15`) **and** the target interface is `lo`, `veth*`, or inside an `ip netns` namespace without a default gateway (`ip route show default` is empty).
2. **No Raw Spoofed Floods on Bridged/Physical NICs:** Never transmit spoofed source IPs over `eth0` (WSL2 NAT virtual NIC) or Windows physical Wi-Fi adapters.
3. **Target Listener Required:** Always start a local sink server (e.g., `python3 -m http.server` or minimal Rust echo listener inside the target namespace) and cap packet rate (`--pps 500 --duration 10`) so the test exercises NetChronos rather than exhausting Windows host sockets.
4. **Honest Disclosure:** State explicitly in `README.md`, `docs/limitations.md`, and demo captions: *"Incident markers are heuristic indicators. All demo anomalies are synthetically generated in an isolated local loopback/veth lab; capture, parsing, storage, and detection pipelines are real."*

---

## K. Open Questions & v2 Extensions

1. **Window Alignment vs. Sliding Sub-Buckets:** Should `1 s` detection ticks evaluate strictly aligned tumbling `1 s` buckets (`0..1000 ms`, `1000..2000 ms`) or hop every `250 ms` over a 4-quarter sliding `1 s` window? (Tumbling simplifies `1 ms -> 1 s` rollup from Section 13; hopping halves worst-case detection latency from 2 s to ~1.25 s at 4x tick cost.)
2. **Exact Flow-Eviction Interaction During Spoofed Floods:** When `nc-flow` hits its max capacity (e.g., 100k flows) under a spoofed `/0` SYN flood, random/FIFO eviction could prematurely evict *legitimate* long-lived elephant flows and cause false retransmit or missing-RTT artifacts. Should `nc-flow` partition or prioritize `Established` flows over `SynReceived` half-open entries during eviction?
3. **WSL2 Software Timestamp Jitter Floor:** How wide is `libpcap` software timestamp jitter on `lo` / `veth` inside WSL2 Ubuntu-22.04 under `i5-13420H` load? This empirically determines the minimum reliable `+delta_ms` floor for `LatencyTailSpike` (`20 ms` vs. `5 ms`) and `Microburst` (`1 ms` vs. `10 ms`).
4. **v2 Extensions:** Seasonal Holt-Winters / Brutlag baselines for 24h+ continuous captures (`about.md` §27 #10); IPv6 + ICMPv6 Neighbor/Unreachable (`PortUnreachable` signals UDP scans); QUIC Spin-bit passive RTT estimation; HyperLogLog per-bucket distinct source counting (`distinct_src` in `about.md` §13).

---

## 5.1 Verify (Verification Checklist & Acceptance Gates)

- [ ] **No Gaussian EWMA anywhere in `nc-detect`:** Confirmed `RollingRobustStats` uses `Median + 1.4826 * MAD` with floor and incident-state freeze.
- [ ] **Bounded memory under flood:** `SpaceSavingTopK` uses fixed array ($K=16$); `nc-flow` caps half-open entries and exports eviction counter.
- [ ] **One-way SPAN resilience:** Replaying a trace stripped of server->client responses emits `0` false-positive `SynFlood` markers during calm traffic and flags capture visibility as `UnidirectionalDegraded`.
- [ ] **Byte-weighted loss verified:** Synthetic trace with small-packet keepalive drops vs. 1460 B MSS drops confirms `rtx_byte_ratio` drives severity accurately without small-packet false alarms.
- [ ] **Incident merging verified:** A `10 s` flood with a deliberate `1.5 s` pause at `t = 5 s` produces **exactly 1** merged `IncidentMarker` covering `[t_start, t_end]`.
- [ ] **WSL2 fallback verified:** `scripts/inject_netem_pcap.py` and `scripts/lab_proxy.py` run cleanly on stock WSL2 Ubuntu-22.04 without requiring `sch_netem` kernel compilation.
- [ ] **Safety guardrail unit test:** Running `scripts/gen_syn_flood.py --dst-ip 8.8.8.8` aborts immediately with non-zero exit status and sends `0` packets.

---

## 5.2 Red-Team (Adversarial & Failure-Mode Critique)

1. **Adversarial Evasion — Slow-Ramp & Pulsing Floods ("Pulse Wave" DDoS):**
   - *Attack:* Attacker sends a `500 ms` burst at `10,000 SYN/s` followed by `1,500 ms` silence, or ramps `SYN` rate by `+5%/sec` over 2 minutes.
   - *Failure mode:* If `M_enter = 2` consecutive `1 s` windows strictly requires both windows to exceed `T_enter`, a 1s-on / 1s-off pulse wave could evade `SynFlood` forever, while a slow ramp pushes up `RollingRobustStats` before crossing `T_enter`.
   - *Mitigation:* `NonParametricCusum` catches slow sustained ramps because $S_t^+$ accumulates small persistent positive shifts; adding a **`100 ms` peak-SYN spike detector** (`max_100ms_syn > 100`) catches pulse waves that oscillate inside `1 s` boundaries.
2. **Adversarial State Poisoning — Eviction Thrashing:**
   - *Attack:* Flood uses spoofed `src_ip`s with `SYN` + occasional fake `FIN`/`RST` to neutralize `SYN - (FIN+RST)` CUSUM balance!
   - *Failure mode:* Spoofed `SYN+FIN` or paired fake `RST`s cancel out the Wang-et-al. CUSUM difference, while filling `nc-flow` and evicting real flows.
   - *Mitigation:* Track **`handshake_completed` (actual 3-way `SYN -> SYN-ACK -> ACK` progression)** separately from `FIN/RST` counts when bidirectional, and treat simultaneous sudden `flow_eviction_rate` spikes + `SYN` rate spikes as an explicit high-cardinality anomaly signal.
3. **Failure Mode — `100%` Packet Drop / Ring Overflow Hides the Incident:**
   - *Scenario:* At extreme burst rates, the SPSC ring buffer or libpcap kernel buffer drops 80% of packets.
   - *Mitigation:* Never treat `drops > 0` silently; emit a dedicated **`CaptureDrop` system marker** whenever `ring_drops + kernel_drops > 0` in a window so the user knows telemetry is incomplete and `RTT` / `retransmit` ratios are compromised!
4. **Failure Mode — Short Replay (< 5 s) Never Calibrates:**
   - *Scenario:* User opens a 3-second Wireshark sample capture like `pkt.TCP.synflood.spoofed.pcap`.
   - *Mitigation:* Because `WarmupFloor` hard safety thresholds run unconditionally from packet #1 (`t = 0`), a 2-second spoofed flood sample still fires `SynFlood` (`capture_mode = WarmupFloor`) without requiring 5–60 seconds of quiet preamble.

---

## 5.3 ADRs (Architecture Decision Records)

### ADR-014-01: Replace Gaussian EWMA with Rolling Median + MAD (`1.4826 * MAD`) + Non-Parametric CUSUM
- **Status:** Accepted (Supersedes `about.md` §14 Gaussian `mean + n * sigma`)
- **Context:** Network traffic rates and RTTs are empirically heavy-tailed ($\alpha < 2$, infinite variance, LRD) and zero-inflated (`RST/s`, `rtx/s`). Gaussian EWMA suffers 0% breakdown point (single bursts poison variance and mask later incidents; zero streams collapse $\sigma \to 0$).
- **Decision:** Use a 60-sample circular buffer computing exact `Median + 1.4826 * MAD` (with a hard $\sigma_{\text{floor}}$ and minimum activity gates) plus non-parametric CUSUM ($S_t^+$) for persistent directional shifts, and freeze baseline updates during `PENDING`/`ACTIVE`/`COOLDOWN` states.
- **Consequences:** Slightly more state per metric (`60 * 8 = 480` bytes vs `16` bytes for EWMA) and $O(W \log W)$ sort once per second (~1.2 µs); eliminates zero-inflation false positives and baseline poisoning. Seasonal Holt-Winters is explicitly deferred to v2/Stretch (`about.md` §27) because 10-minute demos lack multi-day cycles.

### ADR-014-02: Direction- & Visibility-Aware SYN Flood Signal Instead of Raw `SYN-ACK/ACK` Ratio
- **Status:** Accepted (Supersedes `about.md` §14 raw `SYN-ACK/ACK completion ratio`)
- **Context:** `about.md` §14 proposes `SYN-ACK/ACK completion ratio < R`, which misfires permanently on one-way SPAN captures, conflates data `ACK`s with 3rd-handshake `ACK`s, and attributes high-volume NAT gateways as offenders.
- **Decision:** Track per-flow handshake completion (`SynSent -> SynRcvd -> Established`) in `nc-flow`, auto-detect interface-level one-way capture blindness (`syn > 20 && syn_ack == 0`) to fall back to `UnidirectionalDegraded` CUSUM mode, and rank offenders via `SpaceSavingTopK` by **uncompleted SYNs** rather than raw SYN count.
- **Consequences:** Prevents constant false alarms on asymmetric taps and busy NATs; adds 2 state flags to `Flow` and one `u32` counter (`handshake_completed`) to `1 ms` buckets.

### ADR-014-03: Byte-Weighted Retransmission Ratio + Activity Floor as Primary Loss Metric
- **Status:** Accepted (Refines `about.md` §14 packet-count retransmit ratio)
- **Context:** Packet-count ratios (`retransmits / data_packets`) over-weight small control/keepalive segments and under-weight lost 1460 B MSS payload segments, while un-gated denominators fire on 1-of-4 packet windows.
- **Decision:** Track `retransmit_bytes` and `tcp_payload_bytes` in `nc-flow` and bucket accumulators; trigger `RetransmitSpike` primarily on `rtx_byte_ratio > 0.05` (with `rtx_pkt_ratio` reported alongside) gated by `tcp_payload_bytes >= 32 KB` (or `data_pkts >= 50`).
- **Consequences:** Accurate reflection of application goodput impact; requires incrementing one `u64` byte accumulator per data/retransmit packet.

### ADR-014-04: Fast 5-Second Warmup + Unconditional Hard Floors + Hysteresis/Cooldown Merging
- **Status:** Accepted
- **Context:** The 30-second demo (`about.md` §22) starts normal traffic at `0–5 s` and floods at `5–10 s`. Standard multi-minute warmups would miss the demo entirely, while unmerged 1 s alerts fragment a 10 s flood into multiple markers.
- **Decision:** Set `T_warmup = 5 s` (`5` windows), enforce unconditional `WarmupFloor` emergency thresholds from `t = 0`, require `M_enter = 2` consecutive `1 s` windows (backdating `start_ts` to window 1), apply Schmitt-trigger hysteresis (`T_enter > T_exit`), and maintain a `4 s` `COOLDOWN` merge window.
- **Consequences:** Catches short 2–30 s replay captures reliably while producing single clean `[t_start, t_end]` incident markers on sustained floods.

### ADR-014-05: Dual-Path WSL2 Validation Harness (Userspace Proxy/PCAP Perturbation + Optional `tc netem`)
- **Status:** Accepted
- **Context:** Stock WSL2 Ubuntu-22.04 kernels omit `CONFIG_NET_SCH_NETEM`, causing `tc netem` scripts (`about.md` §18/§19) to fail out of the box unless the developer recompiles the Linux kernel.
- **Decision:** Provide an offline `scapy` perturbation generator (`inject_netem_pcap.py`) and live `127.0.0.1` asyncio loss/jitter proxy (`lab_proxy.py`) as the primary WSL2-compatible validation path, keeping `tc netem` + `ip netns` (`veth`) as an auto-detected Tier-2 path; enforce strict loopback/RFC 2544 IP allowlists in all generator scripts.
- **Consequences:** Reproducible CI and local demo execution on unmodified WSL2 Windows 11 laptops without kernel-build blockers or accidental external traffic generation.
