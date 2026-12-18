# Domain 20: Legal, Ethical, Privacy-by-Design & Safe Lab Operations

| Field | Value |
|---|---|
| **Priority** | **P0** (Blocking pre-build gate before live capture, demo scripts, or public repo initialization) |
| **Date** | 2026-12-14 |
| **Domain** | 20 — Indian Cyber/Privacy/Telecom Law, Campus AUP, Dataset Licensing, Privacy-by-Design & Safe Lab Ops |
| **Builder Context** | 2nd-year B.Tech CS student at BML Munjal University (BMU) + IIT Madras BS in Data Science, operating from India (student hostel / campus / home networks) |
| **Primary Inputs** | [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (Sections 3, 7, 8, 10, 12, 15, 17, 18, 22, 23, 25, 26, 27, 30); statutory texts & regulatory notifications verified via web search as of **2026-12-14** |
| **Status** | Complete — challenges [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) Sections 8, 10, 12, 15, 17, 18, 22, 23, 26 before code starts |

> [!CAUTION]
> **NOT LEGAL ADVICE:** This document is an educational systems-engineering and risk-mitigation analysis written from a technical engineering perspective. Nothing herein constitutes legal advice, creates an attorney–client relationship, or substitutes for consulting a qualified Indian cyber/privacy lawyer, institutional legal counsel, or the university IT / Computer Centre team. All statutory summaries below must be cross-checked against authoritative Gazette / India Code texts before relying on them for compliance.

---

## Section A: Scope, Threat Context & Why Engineering Defaults Matter

NetChronos is a continuous network packet flight recorder (`nc-capture`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`, `nc-server`, `nc-cli`) paired with synthetic incident-generation scripts (`scripts/gen_syn_flood.py`, `scripts/netem_loss.sh`). Even though [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L146-L153) scopes v1 as header-only and non-payload, a student building and demoing a packet recorder + `scapy` SYN flood generator on Indian student networks faces **four real exposure surfaces**:

1. **Passive Capture Surface:** Reading packets from a shared physical interface (`wlan0`, `eth0`, or Windows Npcap host adapter), accidentally storing peer MACs, campus/home IPs, or L7 payload bytes (DNS queries, unencrypted HTTP tokens, TLS SNI) inside `snaplen = 128` captures.
2. **Active Traffic-Generation Surface:** Running `scripts/gen_syn_flood.py` or port-scan probes across shared Wi-Fi, hostel Ethernet, or residential ISPs—even toward a consenting friend's machine.
3. **Persistence & Exposure Surface:** Serving an unauthenticated HTTP/WebSocket API (`nc-server`) bound too broadly, retaining indefinitely unencrypted `.nchr` segments on disk, or pushing raw `.pcap` / `.nchr` files (`testdata/sample.pcap`) to a public GitHub repository.
4. **Third-Party Dataset Surface:** Redistributing restricted academic traces (CAIDA, UNSW-NB15, or unredacted community PCAPs) inside Git or benchmark artifacts.

**Core Engineering Thesis:** README disclaimers alone do not protect a 2nd-year student from accidentally committing `testdata/sample.pcap` or firing `scapy` at a shared `10.x.x.x` subnet. Safety, privacy, and legality must be enforced by **code defaults, interface interlocks, schema minimization, and repository hygiene**.

---

## Section B: Indian Legal Landscape — Information Technology Act, 2000

*Status verified via search as of 2026-12-14 (IT Act, 2000 as amended by the IT (Amendment) Act, 2008 and Jan Vishwas (Amendment of Provisions) Act, 2023).*

| Provision | Statutory Scope & Threshold | Penalty / Remedy | How NetChronos / Student Lab Actions Could Touch It |
|---|---|---|---|
| **Section 43** *(Civil Penalty & Compensation)* | Covers 10 acts committed **without permission of the owner or person in charge** of a computer, computer system, or network: accessing/securing access (`43(a)`), downloading/copying/extracting data (`43(b)`), introducing contaminants (`43(c)`), damaging (`43(d)`), disrupting (`43(e)`), denying access to authorized users (`43(f)`), assisting unauthorized access (`43(g)`), etc. **No criminal mens rea required.** | Liability to pay **damages by way of compensation** to the affected person, adjudicated by an Adjudicating Officer (State IT Secretary). | **High relevance:** Running `scapy` SYN floods across campus Wi-Fi (`43(e)`/`43(f)` disruption/denial), ARP-spoofing/sniffing neighbors on hostel LAN (`43(a)`/`43(b)`), or misconfiguring `netem` on a shared interface. A friend's consent does **not** grant permission from the **owner/person in charge of the network** (university/ISP). |
| **Section 66** *(Computer-Related Offences — Criminal)* | Doing any act referred to in **Section 43** **"dishonestly or fraudulently"** (criminal intent). | Imprisonment up to **3 years**, or fine up to **₹5 lakh**, or **both** (bailable under Section 77B). | **Escalation risk:** Probing unauthorized campus/external servers, bypassing NAC/captive portal MAC bindings, or intentionally disguising flood traffic (`RandIP()` spoofing) on non-owned networks invites criminal scrutiny under Section 66 rather than mere civil dispute. |
| **Section 69** *(Interception, Monitoring & Decryption)* | Empowers Central or State Government (via **IT (Procedure and Safeguards for Interception, Monitoring and Decryption of Information) Rules, 2009**) to direct authorized agencies to intercept, monitor, or decrypt information in any computer resource on grounds of sovereignty, security, public order, or offence investigation. | Non-compliance by a subscriber/intermediary/person in charge under **Section 69(4)**: imprisonment up to **7 years** + fine. | Clarifies that **lawful interception/monitoring of third-party traffic is strictly a state sovereign power** subject to procedural safeguards—private individuals and students have **zero** lawful interception authority over shared/third-party traffic. |
| **Section 72A** *(Disclosure in Breach of Lawful Contract)* | Obtaining access to personal information while providing services under a lawful contract and disclosing it without consent / in breach of contract with intent or knowledge of likely wrongful loss or wrongful gain. | **Updated by Jan Vishwas Act, 2023** (IT Act provisions notified Oct 31, 2023 via S.O. 4745(E), effective **Nov 30, 2023**): decriminalized from 3 yrs imprisonment/₹5L fine to a **civil penalty up to ₹25 lakh**. | Relevant if a student works as an intern/research assistant or campus IT helper with contractual access to real network telemetry and leaks/publishes unredacted captures (e.g., on GitHub or in a blog). |
| **Section 43A** *(Body Corporate Negligence — Transitioning)* | Compensation by a body corporate handling SPDI (2011 Rules) that fails to maintain reasonable security practices. | **Omitted / Repealed by Section 44(2)(a) of DPDP Act, 2023**, effective **May 13, 2027** (when DPDP Phase 3 commences; 2011 SPDI Rules lapse simultaneously). | Applies to body corporates rather than solo students, but signals India's shift from civil compensation to strict regulatory enforcement under DPDP. |
| **CERT-In Directions (28 Apr 2022)** | 6-hour cyber incident reporting & 180-day ICT log retention in Indian jurisdiction under Section 70B. | Applicable to service providers, intermediaries, data centres, body corporates, VPS/VPN providers, and government bodies. | **Does not apply to individuals/students acting in a personal capacity** (confirmed in official CERT-In FAQs), **does** apply to the university's own IT infrastructure—which is one reason campus IT aggressively monitors & retains NAC/DHCP/firewall logs of student devices! |

---

## Section C: Indian Legal Landscape — Digital Personal Data Protection Act, 2023 & Rules, 2025

*Status verified via search as of 2026-12-14.*

### 1. Enactment & Phased Commencement Status (Late 2026)
- **DPDP Act, 2023:** Received Presidential assent on **11 August 2023**.
- **DPDP Rules, 2025:** Notified by MeitY in the Official Gazette on **13 November 2025** (**G.S.R. 846(E)**) establishing an 18-month staged rollout:
  - **Phase 1 (13 November 2025 — Active):** Definitions, rule-making powers, and establishment of the **Data Protection Board of India (DPBI)** (Rules 1, 2, 17–21).
  - **Phase 2 (13 November 2026 — Active as of last month):** Consent Manager registration and operational framework (Rule 4, Section 6(9)).
  - **Phase 3 (13 May 2027 — Upcoming in 5 months):** Substantive Data Fiduciary obligations (notices, consent, **Section 8(5)** "reasonable security safeguards" carrying a Schedule maximum penalty ceiling of **₹250 crore**, **Section 8(6)** 72-hour/prompt breach notification carrying up to **₹200 crore**, Data Principal rights, children's data), alongside **Section 44(2)(a)** omitting IT Act Section 43A.
  - **October 2026:** MeitY issued a **Removal of Difficulties Order** under Section 43(1) (clarifying consent mechanisms for persons with disabilities).

### 2. Are IP Addresses, MAC Addresses & DNS Queries "Personal Data"?
- **Section 2(t)** defines *"personal data"* as **"any data about an individual who is identifiable by or in relation to such data"** (and **Section 2(n)** defines *"digital personal data"* as personal data in digital form).
- Because the test is **functional identifiability** ("by or in relation to"), technical identifiers are personal data whenever they can single out a living individual—directly or in combination with other records:
  - **IPv4/IPv6 addresses + timestamps:** Personal data whenever linkable to a specific person via DHCP leases, ISP IPDRs, campus 802.1X/RADIUS/Captive Portal logs, or home NAT device attribution.
  - **Ethernet MAC addresses:** Strongly identifying device hardware identifiers tied to a single laptop/phone NIC (and often mapped directly to a student's roll number in campus NAC).
  - **DNS query names (`qname`) & TLS SNI:** Behavioral metadata revealing an individual's browsing habits, health/financial/political interests, and internal hostnames.
- **Implication for NetChronos:** Even without storing L7 payloads, storing raw un-anonymized IPs, MACs, and DNS query names alongside microsecond timestamps constitutes storing **digital personal data** whenever third-party or multi-user traffic is captured.

### 3. Statutory Boundaries & Exemptions — What Applies vs What Does Not
1. **Personal or Domestic Purpose — Section 3(c)(i):** The DPDP Act **does not apply** to personal data processed by an individual for *"personal or domestic purposes."*
   - *Safe boundary:* Capturing **solely your own traffic** on your personal loopback (`127.0.0.1`), an isolated `ip netns`/`veth` lab, or a dedicated personal device does not trigger Data Fiduciary duties.
   - *Trap:* Capturing traffic of hostel neighbors, roommates, or shared LAN users—and especially **publishing** or **sharing** it on GitHub, X, or Hacker News—exits "personal or domestic" scope immediately.
2. **Publicly Available Data — Section 3(c)(ii):** Only excludes personal data made publicly available by the Data Principal themselves or under legal obligation. **Passively observable wireless/LAN headers or unencrypted broadcasts are NOT "publicly available"** under Section 3(c)(ii).
3. **Research, Archiving & Statistical Exemption — Section 17(2)(b):** Exempts processing strictly necessary for research, archiving, or statistical purposes **only if** (a) it is **not used to take any decision specific to a Data Principal**, and (b) it complies with **prescribed standards** (Rule 16 & Second Schedule: lawful acquisition, data minimization, accuracy, reasonable security safeguards, retention limits). An individual student building an open-source portfolio project without institutional authorization and lawful trace acquisition **cannot rely on Section 17(2)(b)** to sniff campus traffic.

---

## Section D: Indian Legal Landscape — Telegraph Act Repeal & Telecommunications Act, 2023

*Status verified via search as of 2026-12-14.*

- **Enactment & Repeal:** The **Telecommunications Act, 2023** received Presidential assent on **24 December 2023**. Under the first commencement tranche (**26 June 2024** — bringing into force Sections 1, 2, 10–30, 42–44, 46, 47, 50–58, 61, 62) and second tranche (**5 July 2024**), it **repeals the Indian Telegraph Act, 1885** and the Indian Wireless Telegraphy Act, 1933.
- **Section 20 & 2024 Interception Rules:** **Section 20** replaces Section 5(2) of the 1885 Act, empowering only the Central/State Government to order interception, detention, or disclosure of messages in public emergencies or for public safety/sovereignty/public order. Operational procedure is governed by the **Telecommunications (Procedures and Safeguards for Lawful Interception of Messages) Rules, 2024** (notified **6 December 2024**, **G.S.R. 754(E)**), superseding Rules 419 and 419A of the Indian Telegraph Rules, 1951. Only the **Union Home Secretary** or **State Home Secretary** (with strict emergency Joint Secretary confirmation + Review Committee oversight) may authorize interception by designated agencies.
- **Section 42(2) — Unlawful Interception & Unauthorized Network Access:**
  - **Section 42(2)(a):** Gaining or attempting unauthorized access to a telecommunication network or accessing/transferring authorized entity data (CDRs, IPDRs, subscriber records).
  - **Section 42(2)(b):** Directly or indirectly **unlawfully intercepting a message**.
  - **Penalty:** Imprisonment up to **3 years**, or fine up to **₹2 crore**, or **both**.
- **Engineering Boundary:** Never attach NetChronos to an ISP modem bridge/span port carrying third-party subscriber traffic, public Wi-Fi routers, or university trunk/access ports without explicit written authorization from the network operator.

---

## Section E: University, Hostel & ISP Acceptable-Use Policies (AUP) & NAC/IDS Triggers

In practice, **the fastest and highest-probability failure mode for an Indian CS student is NOT a courtroom trial—it is automated Campus NAC quarantine and Student Disciplinary Committee suspension right before mid-sems or placements.**

### 1. Institutional Policy Reality (BMU & IIT Madras Context)
- **BML Munjal University (BMU):** BMU's Acceptable IT and Network Use framework (documented in the Student Handbook / Code of Conduct via the MAITRI portal) prohibits:
  1. Executing scripts, programs, or automated commands that **disrupt or degrade** network or system performance;
  2. Deploying tools designed to probe vulnerabilities or inspect/attack network traffic (**unauthorized packet sniffers, port scanners, password crackers, hacking utilities**) on the BMU network;
  3. Hiding, falsifying, or obfuscating **device identification** (MAC spoofing / IP spoofing) when authenticating to the campus network.
- **IIT Madras (P.G. Senapathy Centre for Computing Resources IT AUP):** Explicitly prohibits **port scanning, vulnerability scanning, or security scanning** from user accounts/devices without prior explicit notification and coordination with the Computer Centre. Violations trigger review by the institutional Disciplinary Committee, network revocation, account suspension, and further academic disciplinary sanctions.
- **Indian Consumer / Hostel ISPs:** Residential and hostel broadband providers enforce anti-DDoS scrubbing, outbound TCP SYN rate caps, and DoT/CERT-In abuse handling; outbound floods or spoofed source IPs trigger automated port shutdown and subscriber blacklisting.

### 2. Why "Passive Promiscuous Mode" & "Consenting Friend's IP" Still Trigger Campus Alarms

| Action | Technical Reality on Campus / Hostel Network | Detection Mechanism & Consequence |
|---|---|---|
| **Enabling `promisc=true` on Hostel Wi-Fi / Switched Ethernet** | On modern switched Ethernet and encrypted WPA2/WPA3-Enterprise Wi-Fi (802.1X), a NIC in promiscuous mode **cannot** passively read other students' unicast traffic anyway—switches only forward unicast to the destination port, and Wi-Fi encrypts per-station PTKs. It only captures broadcasts/multicasts (ARP, mDNS, SSDP, DHCP) + your own unicast. | To actually see neighbor unicast on campus L2, someone might try **ARP spoofing, DHCP rogue replies, or MAC flooding**—which are **immediately caught** by switch **Dynamic ARP Inspection (DAI)**, **DHCP Snooping**, **Port Security**, and **Wireless IPS (WIPS)**, auto-disabling the port/user ID via RADIUS. |
| **Port scanning or `scapy` SYN flood against a "friend's IP" on campus Wi-Fi** | Even if your friend verbally (or even in writing) says *"test SYN flood on my laptop IP `10.14.x.y`"*, **your friend does not own the Wi-Fi AP, distribution switches, campus firewall, or NAC**. Flood packets saturate AP airtime, exhaust stateful firewall connection-tracking (`conntrack`) tables, and trip Suricata/Snort/Aruba/Cisco ISE SYN-flood and port-sweep signatures. | **802.1X / Captive Portal + DHCP logs tie your source MAC & IP directly to your student roll number.** Campus SOC quarantines your device/account within seconds and escalates to Student Affairs / Disciplinary Committee. |
| **Spoofed Source IP (`RandIP()`) in `scapy` on Campus LAN** | Sending packets with spoofed source IPs on an L2 port fails **uRPF / IP Source Guard**, trips firewall anomaly rules, and violates BMU's ban on obfuscating device identity. | Immediate switch port shutdown / MAC ban + disciplinary notice for spoofing. |

**Rule of Thumb:** If a single packet from a synthetic test or attack simulation traverses a **physical switch, campus AP, or ISP router**, you are testing **someone else's infrastructure**, regardless of who owns the destination endpoint.

---

## Section F: Public Packet Datasets — Licenses, Privacy & Redistribution Rules

Never treat "publicly downloadable PCAP" as "free to commit to GitHub or use commercially."

| Dataset | Content & Anonymization | License / Terms of Use | Redistribution in NetChronos Git Repo? | Required Action for NetChronos |
|---|---|---|---|---|
| **Wireshark SampleCaptures** (`wiki.wireshark.org/SampleCaptures`) | Diverse community-contributed protocol traces (HTTP, DNS, TCP edge cases, malformed frames). **Mixed provenance:** some historical traces contain unredacted payloads/PII. | Wiki content is **GNU GPL**, but individual uploaded `.pcap` files carry no uniform permissive OSS license and belong to original uploaders. | **NO** — do not bulk-commit downloaded sample captures into `testdata/`. | Download individual vetted files dynamically via script during local/CI tests; verify zero PII before deriving synthetic unit-test byte arrays. |
| **MAWI / WIDE Traffic Archive** (`mawi.wide.ad.jp`) | Real Japanese Internet backbone traces (Samplepoints B/F). **IPs anonymized via Crypto-PAn**; application payloads truncated. | Free for **non-commercial networking research, tool development, and benchmarking**; attribution to **MAWI Working Group (WIDE Project)** expected. | **NO** — traces are large (hundreds of MB/GB) and external mirroring in a git repo is unnecessary and poor practice. | Fetch via `scripts/fetch_datasets.sh` with SHA-256 check; credit MAWI/WIDE in `docs/benchmarks.md`. |
| **Netresec Public PCAP Files** (`netresec.com/?page=PcapFiles`) | Curated directory linking to third-party forensics, ICS/SCADA, CTF, and malware captures. | **Heterogeneous:** Netresec-authored material uses specific CC/commercial terms; linked external captures retain **original owners' licenses** and may contain real-world malware/artifacts. | **NO** — never bundle third-party PCAPs without checking the specific source capture's explicit license. | Link only to specific verified captures in docs; fetch locally if needed and `.gitignore` downloaded artifacts. |
| **CIC-IDS2017** (UNB / CIC) | Lab-generated benign + attack traffic (including DoS/SYN/port-scan PCAPs & CSVs). | UNB/CIC policy explicitly **permits mirroring & redistribution** provided **mandatory citation** (*Sharafaldin, Lashkari, & Ghorbani, ICISSP 2018*) and context are included. | **NO (Size & Hygiene)** — raw PCAPs are tens of GBs; do not bloat Git. | Fetch externally for offline benchmark runs; cite the ICISSP 2018 paper in `docs/benchmarks.md`. |
| **UNSW-NB15** (UNSW Canberra / ACCS) | Hybrid real-normal + synthetic-attack PCAPs (~100 GB). | Free **strictly for academic research in perpetuity**; **commercial use strictly prohibited** without approval; must cite *Moustafa & Slay (2015)*. | **STRICTLY NO** — NetChronos is a public MIT/Apache-2.0 portfolio repo; embedding non-commercial-only datasets taints repo licensing. | Keep strictly external (`scripts/fetch_datasets.sh` with non-commercial warning); cite Moustafa & Slay if referenced in benchmarks. |
| **CAIDA Traces** (`caida.org`) | High-speed passive/active Internet backbone traces (restricted academic access). | Governed by **CAIDA Acceptable Use Agreement (AUA / AUP)**: requires institutional registration, **STRICTLY NO REDISTRIBUTION** outside immediate research group, **NO de-anonymization / re-identification**. | **NEVER** — strict contractual & ethical prohibition. | **Never** mirror, commit, share screenshots of raw CAIDA rows, or include CAIDA URLs in automated public fetchers. |

---

## Section G: Safe-Use Operational Rules, Isolated Lab Architecture & Git Hygiene

### 1. Traffic Allowed vs. Traffic Prohibited

| Category | Status | Scope & Conditions |
|---|---|---|
| **Synthetic unit-test byte frames** (`testdata/synth_*.pcap`) | **ALLOWED** (commit to Git) | Hand-crafted or seeded Python/Rust generator using **RFC 5737 test IPs** (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) or `127.0.0.1` and dummy MACs (`02:00:00:00:00:01` locally administered). Zero real hosts, zero real DNS names. |
| **Isolated Linux `ip netns` + `veth` + `tc netem` capture** | **ALLOWED** | All demo SYN floods, RST storms, and packet-loss runs happen inside kernel-isolated virtual interfaces with **zero packets touching `wlan0`/`eth0`/campus switches**. |
| **Loopback (`lo` / `127.0.0.1`) self-traffic** | **ALLOWED** | Local HTTP/gRPC/test-server traffic on your own machine. (Note: on Windows, `Npcap Loopback Adapter` only captures local loopback). |
| **Self-only personal LAN capture (replay dev only, never committed)** | **CONDITIONAL** | Only on a **home/private router you control** (NOT campus/hostel Wi-Fi), strictly with `promisc=false`, BPF filter `host <your-own-local-ip>`, stored outside Git or in `.gitignore`d `captures/` directory, and auto-deleted by retention ring. |
| **Promiscuous sniffing (`promisc=true`) on campus/hostel/public Wi-Fi** | **PROHIBITED** | Captures multi-user broadcast/mDNS/ARP/DHCP identifiers and violates campus IT AUP + DPDP Section 3(c) boundary. |
| **Any SYN flood, RST injection, or port scan across `wlan0`/`eth0`/VPN** | **PROHIBITED** | Violates IT Act Sec 43(e)/(f), Telecom Act Sec 42(2) boundaries if crossing telecom networks, and Campus IT AUP—even against a friend's IP. |

### 2. Recommended Isolated Lab Setup (Linux / WSL2)
Run all live demos and `gen_syn_flood.py` / `netem_loss.sh` inside a dedicated **Linux Network Namespace (`ip netns`)** connected by a `veth` pair—completely air-gapped from physical NICs (`wlan0`/`eth0`) and the default gateway:

```bash
# 1. Create two isolated namespaces + veth pair (no default route to internet/campus!)
sudo ip netns add nc-client
sudo ip netns add nc-server
sudo ip link add veth-cli type veth peer name veth-srv
sudo ip link set veth-cli netns nc-client
sudo ip link set veth-srv netns nc-server

# 2. Assign RFC 5737 TEST-NET-1 /30 addresses (not routable anywhere)
sudo ip netns exec nc-client ip addr add 192.0.2.1/30 dev veth-cli
sudo ip netns exec nc-server ip addr add 192.0.2.2/30 dev veth-srv
sudo ip netns exec nc-client ip link set lo up && sudo ip netns exec nc-client ip link set veth-cli up
sudo ip netns exec nc-server ip link set lo up && sudo ip netns exec nc-server ip link set veth-srv up

# 3. Optional: inject 10% packet loss / 40ms jitter inside namespace only
sudo ip netns exec nc-server tc qdisc add dev veth-srv root netem delay 40ms 10ms loss 10%

# 4. Run local test server + NetChronos capture inside nc-server; run flood inside nc-client
sudo ip netns exec nc-server python3 -m http.server 8080 --bind 192.0.2.2 &
sudo ip netns exec nc-server ./target/release/netchronos record --iface veth-srv --bind 127.0.0.1:3000
sudo ip netns exec nc-client python3 scripts/gen_syn_flood.py --target 192.0.2.2 --port 8080 --iface veth-cli
```

- **Why WSL2 also helps (and its caveat):** Inside WSL2, Linux sees only the Hyper-V virtual NAT NIC (`eth0`), isolating physical host Wi-Fi broadcast frames from WSL2 namespaces. However, on native Windows with **Npcap**, Npcap *can* capture directly on the physical Wi-Fi NIC—never run `netchronos record` against the physical Wi-Fi adapter on campus!
- **Cleanup:** `sudo ip netns del nc-client && sudo ip netns del nc-server` tears down all virtual links cleanly.

### 3. Safe Git Hygiene
- **Never commit user captures.** Only deterministic, synthetic fixtures generated from RFC 5737 IPs (`testdata/synth_*.pcap`) belong in Git.
- Ignore all user capture paths, `.pcap` / `.pcapng` / `.cap` / `.nchr` / `.key` files by default, and enforce a pre-commit hook that rejects staged files matching libpcap (`d4c3b2a1`, `a1b2c3d4`), pcapng (`0a0d0d0a`), or NetChronos (`NCHR`) magic bytes outside explicit `testdata/synth_*.pcap` allowlists.

---

## Section H: Privacy-by-Design Architecture for NetChronos

### H.1 Header-Only Default & Fixing the `snaplen = 128` Payload Bleed
[`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222) specifies `snaplen = 128` ("96 to 128 bytes is enough for headers... Use 128") while Section 7 claims *"Headers only... keeps storage small and the privacy story simpler."* **There is a real byte-budget mismatch:**
- Standard Ethernet II (`14 B`) + IPv4 without options (`20 B`) + TCP without options (`20 B`) = **54 bytes** (or **42 bytes** for UDP).
- Capturing `snaplen = 128` pulls **74 bytes of TCP payload** or **86 bytes of UDP payload** into the ring buffer! That covers full **DNS query names**, early **HTTP request paths / `Host` / short `Authorization` headers**, and early **TLS ClientHello** bytes.

**Privacy-by-Design Solution:**
1. **Separate Capture Buffer Size from Persisted Schema:** Keep `SLOT_BYTES` (`128 B` capture snaplen) in the ring buffer *only* so IPv4 options (up to `60 B`) + TCP options (up to `60 B`) + Ethernet + VLAN (`18 B`) are never truncated mid-header.
2. **Strict L3/L4 Persisted `PacketMeta` Default:** `nc-parse` parses headers inside the ring slot and extracts **only** `PacketMeta` (`ts_us, wire_len, src_ip, dst_ip, src_port, dst_port, proto, tcp_flags, seq, ack, payload_len`). It **must NOT persist L7 payload bytes, Ethernet MAC addresses, or DNS `qname` strings** to disk by default.
3. **DNS Metadata Minimization:** By default, parse only fixed 12-byte DNS header counters (`tx_id`, `qr`, `rcode`, `qdcount`) for the `dns_errors` bucket metric in [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L542); require an explicit **`--capture-dns-names`** opt-in flag (disabled by default) if someone wants DNS `qname` inspection in a lab.
4. **Ring Slot Scrubbing:** Overwrite/zeroize ring slot payload tail on consumer pop (or disable core dumps via `prctl(PR_SET_DUMPABLE, 0)` in release capture mode) so transient L7 bytes in the 128-byte ring never leak to crash dumps.

### H.2 Optional Keyed IP Anonymization: Keyed BLAKE3 / HMAC vs. Prefix-Preserving Crypto-PAn / `ipcrypt-pfx`

[`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L934) notes *"IPs are still personal data; add retention limits and access control"*, yet no anonymization subsystem exists in the crate plan. Here is the engineering comparison for adding `--anonymize-ips` (`nc-parse` / `nc-store`):

| Criterion | Truncated Keyed BLAKE3 (`u32`) *(or HMAC-SHA256→`u32`)* | Dictionary 128-bit Keyed BLAKE3 (`blake3::keyed_hash`) | Prefix-Preserving `Crypto-PAn` *(2002)* or **`ipcrypt-pfx`** *(`draft-denis-ipcrypt`)* |
|---|---|---|---|
| **Fits `PacketMeta` `u32` + Columnar `nc-store`?** | Yes (`u32`), **but broken** (see collisions below). | Requires widening IP display/dictionary keys to `u128`/`[u8; 16]` (though block dictionary indices stay `u16`/`u32`). | **Yes — native 32-bit `u32 -> u32` bijection** (and `ipcrypt-pfx` also supports native 128-bit IPv6 for stretch goals). |
| **Collision Risk** | **HIGH (Fatal):** Truncating 256-bit keyed BLAKE3 to 32 bits yields a 50% collision chance at $\approx 77{,}163$ distinct IPs (birthday bound $\sqrt{2^{32}}$) and ~1% at ~9,300 IPs. A spoofed SYN flood or MAWI trace **silently merges unrelated hosts** in `nc-flow` and `top offenders`! | **Negligible** ($2^{-64}$ at 128-bit truncation). | **ZERO collisions** (true bijective permutation on $\{0,1\}^{32}$). |
| **Subnet / Prefix Topology** | Destroyed (every host looks unrelated). | Destroyed (strongest topological unlinkability across hosts in the same `/24`). | **Preserved:** hosts sharing a $k$-bit prefix share the anonymized $k$-bit prefix. Allows `/24` scan detection, lab vs external clustering, and better dictionary/prefix compression. |
| **Cryptographic Primitive & Rust Fit** | `blake3::keyed_hash(&key, &ip_be)` — native PRF (no outer/inner HMAC padding needed; faster than HMAC-SHA256). | Pure Rust `blake3` crate (single fast dependency, SIMD-accelerated). | **Crypto-PAn:** 32 sequential AES-128 block calls per IPv4 (cacheable via top-bit lookup tables). **`ipcrypt-pfx` (`ipcrypt-rs` / `ipcrypt2`):** modern IETF draft using XOR of two independently keyed AES-128 operations per bit; stronger security margins & pure Rust support. |
| **Reversibility & Key Lifecycle** | One-way PRF (cannot decrypt from hash even with key, though small IPv4 space of $2^{32}$ is **brute-forceable offline if the key leaks**!). | One-way PRF ($2^{32}$ IPv4 brute-forceable **only** if key leaks; safe while key is secret & discarded). | **Reversible (PRP)** if the key is retained; becomes **non-reversible pseudonymization/anonymization** if an **ephemeral CSPRNG key is generated per session and zeroized on exit** (`--anonymize=ephemeral`). |
| **Side-Channel / Semantic Leakage** | Frequency, port (`53`, `443`), RTT, and traffic volume still fingerprint major public servers. | Same behavioral fingerprinting risk, zero subnet correlation. | **Higher inference risk:** public routing table density + known port/volume patterns can expose `/24` allocations to semantic/injection attacks (Fan & Xu 2004). |

**Recommendation:**
1. **Never truncate keyed BLAKE3 to `u32`.** If a non-prefix-preserving `u32` bijection is desired, use a **4-round keyed balanced Feistel PRP over 32 bits** (using BLAKE3 or SipHash-2-4 as the round function — pure Rust, zero collisions, preserves `PacketMeta: u32`) or **128-bit keyed BLAKE3** stored inside `nc-store`'s per-block IP dictionary.
2. **Primary Anonymization Mode (`--anonymize=prefix`):** Implement **`ipcrypt-pfx`** (or pure-Rust **Crypto-PAn** over AES-128, ~80 lines with `aes` crate + `LruCache` memoizing hot IPs so writer-thread overhead is near zero!) defaulting to an **ephemeral 256-bit OS-CSPRNG key zeroized on drop** (`zeroize` crate).
3. **Optional Unlinkable Mode (`--anonymize=unlink`):** 32-bit keyed Feistel PRP (zero collisions, destroys `/24` subnet structure) or 128-bit `blake3::keyed_hash` dictionary tokens for exported shares where subnet preservation is undesirable.
4. **Preserve Special Ranges (Optional Toggle / Tagging):** Distinguish RFC 5737 / loopback `127.0.0.1` or tag anonymized segments in the segment file header `flags` (`FLAG_IP_ANONYMIZED = 1 << 0`) so users never mistake anonymized IPs in the UI for real routable targets (and prefix UI display with `anon:` or render inside `100.64.0.0/10` / clear badge!).

### H.3 Retention Ring Auto-Deletion (`max_disk_bytes` & `max_age_secs`)
Flight-recorder behavior requires bounded retention on disk so forgotten captures never hoard personal network metadata:
- Add explicit CLI & config flags with mandatory defaults:
  - `--max-disk-bytes` (default: **`2 GiB`**, e.g. `2_147_483_648` bytes)
  - `--max-age` (default: **`24h`**, e.g. `86_400` seconds)
  - `--segment-size` (default: `128 MiB` or `10 min`, ensuring quick rotation and small eviction granularity)
- **Deletion Lifecycle:** On every segment seal (or periodic timer), unlink oldest sealed segments until `total_bytes <= max_disk_bytes` AND `now - seg.ts_max <= max_age`. Ensure `nc-server` holds `Arc<SegmentHandle>` around active `mmap` reads (on Linux `unlink` frees directory entry immediately while keeping inode alive until active query drops `Arc`; on Windows/WSL2 avoid open-handle deletion conflicts by tracking active readers and deferring `unlink` to drop).
- Expose `retention_deleted_segments` and `disk_used_bytes / max_disk_bytes` in `GET /api/status`.

### H.4 Query Server Exposure, Origin Guard & Least Privilege
1. **Loopback-Only Default:** `nc-server` **must bind strictly to `127.0.0.1:<port>`** (e.g., `127.0.0.1:8080`). Refuse non-loopback binds (`0.0.0.0` or LAN IP) unless `--unsafe-bind-all --auth-token <token>` is explicitly supplied.
2. **CSWSH / DNS-Rebinding Protection:** Because `nc-server` serves `/api/*` and `/ws/live` without full user accounts in v1, a malicious website open in another browser tab could open `ws://127.0.0.1:8080/ws/live` or fetch `http://127.0.0.1:8080/api/flows`! Add Axum middleware verifying **`Host` matches `127.0.0.1:<port>` / `localhost:<port>`** and **`Origin` (when present) matches local dev/UI origin**, plus a per-startup ephemeral session token passed in the CLI launch URL (`http://127.0.0.1:8080/#token=...`) if high assurance is desired.
3. **Least-Privilege Capture Capabilities:** In Linux docs, instruct `sudo setcap cap_net_raw=eip` (NOT `cap_net_admin`!) for non-promiscuous capture, and keep **`promisc = false` by default** (require explicit `--promisc` flag with a stderr warning).

---

## Section I: Concrete Engineering Specifications (Drop-In Repo Artifacts)

### I.1 Draft `README.md` Legal, Privacy & Responsible Use Notice
```markdown
## Legal, Privacy & Responsible Use

> **Educational Tool — Not Legal Advice.** NetChronos is an engineering project for
> inspecting network performance, packet headers, and synthetic lab incidents.

- **Authorization Required:** Only run live packet capture on interfaces, hosts, and
  virtual networks (`lo`, `ip netns`/`veth`, or private hardware) that you own and control
  with authorization from the network operator. Do **not** run promiscuous capture,
  port scans, or the included traffic-generator scripts on university, hostel, corporate,
  or ISP networks—even against a consenting peer's IP, as shared switches, APs, and
  routers are governed by institutional Acceptable Use Policies and applicable cyber
  and telecom laws (such as India's IT Act 2000, DPDP Act 2023, and Telecommunications
  Act 2023).
- **Privacy Defaults:** NetChronos captures headers (`L3`/`L4` metadata) and drops
  payload bytes and MAC addresses before persistence by default, binds its local UI
  server strictly to `127.0.0.1`, rotates/evicts segments via a bounded disk ring
  (`--max-disk-bytes`), and supports optional IP anonymization (`--anonymize`).
  Note that un-anonymized IP addresses and timestamps remain personal data when
  linkable to individuals—do not publish raw captures or screenshots containing third-party IPs.
- **Synthetic Incidents & Datasets:** Demo incidents (`scripts/gen_syn_flood.py`,
  `scripts/netem_loss.sh`) are **synthetically generated** inside isolated Linux network
  namespaces (`ip netns`) and restrict targets to loopback/lab interfaces by default.
  External benchmark datasets (e.g., MAWI/WIDE, CIC-IDS2017, UNSW-NB15) are **not**
  bundled; obtain them directly from their maintainers under their respective licenses
  and attribution rules (and never redistribute CAIDA traces).
```

### I.2 Mandatory `.gitignore` Rules & Pre-Commit Guard
```gitignore
# User & local network captures — NEVER commit real traffic!
*.pcap
*.pcapng
*.cap
*.nchr
*.nchr.tmp
captures/
data/
logs/

# Anonymization keys & local runtime state
*.key
*.secret
.netchronos/

# Exceptions: deterministic synthetic RFC 5737 test fixtures only
!testdata/synth_*.pcap
```
Paired with a lightweight `scripts/check_no_real_pcaps.sh` (and GitHub Actions CI check) rejecting any tracked `.pcap` / `.pcapng` / `.nchr` file not named `testdata/synth_*.pcap` or containing IPs outside RFC 5737 / `127.0.0.0/8` / `192.0.2.0/24`.

### I.3 Mandatory Safety Interlocks for `scripts/gen_syn_flood.py`
`scripts/gen_syn_flood.py` MUST refuse to send packets unless **all** of the following hold by default:
1. **Target IP Allowlist (Strict):** Target IPv4 must fall inside **`127.0.0.0/8`** (loopback) OR **RFC 5737 / RFC 2544 lab blocks** (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `198.18.0.0/15`). **Reject both public routable IPs AND shared RFC 1918 LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) by default**, because Indian campus/hostel Wi-Fi networks heavily use `10.x.x.x` / `172.16.x.x`!
2. **Interface Isolation Check:** Verify `--iface` is `lo` or starts with `veth` / `br-lab` (or check Linux `/sys/class/net/<iface>/device` does **not** exist, proving it is a virtual interface rather than a physical `wlan*`/`eth*`/`enp*` NIC!) AND verify there is **no default route (`0.0.0.0/0`)** pointing out of `--iface` (by parsing `/proc/net/route`).
3. **Hard Rate & Duration Caps:** Cap default `--pps` (e.g. max `5000` pps) and `--duration` (e.g. max `15` seconds) so a typo cannot lock up the developer's own machine.
4. **No Silent Source Spoofing:** Default source IP to the interface's own IP (not random public IPs via `RandIP()`, which breaks uRPF and looks like a spoofed attack if ever misrouted); restrict randomized demo sources strictly to `192.0.2.0/24` inside `veth`/`netns`.

---

## Section J: Challenges & Proposed Amendments to `about.md`

Every challenge below cites exact sections and lines verified in [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md):

| # | `about.md` Location | Exact Claim / Spec in `about.md` | Engineering / Legal / Privacy Flaw | Proposed Amendment |
|---|---|---|---|---|
| **1** | **Sec 17 & Sec 18** ([L673–674](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L673-L674), [L717](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L717)) | `testdata/*.pcap # small checked-in fixtures` + `sudo tcpdump -i any -w testdata/sample.pcap -c 20000` | **Critical PII leak hazard:** Capturing 20,000 full-length packets on `-i any` on a student laptop sweeps in campus/home DNS queries, session tokens, neighbor mDNS/ARP MACs, and personal traffic—then places it inside a folder marked *"small checked-in fixtures"*. One `git add .` pushes personal data to GitHub. | Split `testdata/synth_*.pcap` (checked-in RFC 5737 synthetic captures) from `.gitignore`d `captures/`. Replace L717 with a synthetic fixture generator + `ip netns` capture command. |
| **2** | **Sec 17 & Sec 22** ([L670](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L670), [L851](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L851), [L858](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L858)) | Ships `scripts/gen_syn_flood.py` without code guardrails; L858 states *"Only attack your own machines and networks in an isolated lab."* | Unconstrained `scapy` SYN flood script in a public repo is a dual-use footgun; *"your own machines"* invites testing between two personal laptops **over campus Wi-Fi**, which trips campus NAC/IDS and violates IT Act Sec 43(e)/(f) & BMU/IITM AUPs. | Mandate IP/interface/route interlocks in `scripts/gen_syn_flood.py` (Sec I.3) and rewrite L858 to explicitly mandate **`lo` or `ip netns` + `veth`** (never physical Wi-Fi/campus Ethernet). |
| **3** | **Sec 7, Sec 8, Sec 10** ([L207](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L207), [L222](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L222), [L360](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L360), [L364](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L364)) | Claims *"Headers only"* while setting `snaplen = 128` and parsing Ethernet MACs + DNS *"first question name"*. | Standard Eth+IPv4+TCP is 54 B (UDP 42 B), so `snaplen = 128` captures **74–86 B of L7 payload** into RAM, while MACs and DNS `qname`s directly identify hardware and user browsing. | Clarify that `128 B` is an **ephemeral ring-slot cap** for IPv4/TCP options, **strip MACs/DNS `qname`/payload before `nc-store` persistence by default**, and scrub ring slots. |
| **4** | **Sec 10, Sec 12, Sec 25** ([L382–394](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L382-L394), [L934](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L934)) | L934 admits *"IPs are still personal data"*, yet `PacketMeta`, `nc-store`, and `nc-cli` define **no IP anonymization feature**. | Builder cannot safely share exported `.nchr` snapshots, screenshots, or demo traces from non-synthetic networks. | Add `--anonymize` (`ipcrypt-pfx` / Crypto-PAn prefix-preserving 32-bit bijection with ephemeral zeroized session key default, plus unlinkable mode) and `FLAG_IP_ANONYMIZED` segment header bit. |
| **5** | **Sec 15 & Sec 27** ([L579–594](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L579-L594), [L976](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L976)) | `nc-server` has no bind-address default; *"Authentication and TLS"* is deferred to Stretch #11. | If `axum` binds `0.0.0.0` (common tutorial boilerplate), everyone on the hostel subnet can query `/api/flows` and `/ws/live`; even on `127.0.0.1`, open browser tabs can abuse CSWSH without `Origin` validation. | Mandate **`127.0.0.1` bind default** and **`Host`/`Origin` header enforcement** in v1 Core (not Stretch #11). |
| **6** | **Sec 8** ([L223](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L223), [L231](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L231)) | `sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netchronos` and `promisc: optional`. | `CAP_NET_ADMIN` allows modifying NIC routing/firewall/promiscuous flags system-wide—excessive privilege for read-only packet capture—and `chmod` permissions aren't specified. | Default to **`cap_net_raw=eip` only**, **`promisc = false` default**, restrict binary permissions (`chmod 750`), and prefer `ip netns` over global host `setcap`. |
| **7** | **Sec 12 & Sec 30** ([L518](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L518), [L1023](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L1023)) | Mentions deleting oldest segments when disk exceeds a cap, without explicit CLI flags or defaults. | Without concrete defaults (`--max-disk-bytes`, `--max-age`), local captures grow unboundedly, increasing personal-data exposure window. | Specify default `--max-disk-bytes 2GiB`, `--max-age 24h`, and reader-safe `mmap` segment eviction in `nc-store` and `nc-cli`. |
| **8** | **Sec 23** ([L863–878](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L863-L878)) | 13-item README skeleton lacks any Legal/Privacy/Responsible Use or Dataset Attribution section. | Reviewers at top firms and HN/r/netsec readers immediately flag packet-capture + SYN-flood repos that omit safety boundaries and dataset licenses. | Insert **Section 12.5: Legal, Privacy & Responsible Use Notice** + dataset attribution into the README skeleton (using Section I.1). |
| **9** | **Sec 26** ([L957](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L957)) | Rates *"Legal or ethical issue with capture"* likelihood as **Low**. | Following L717 + unguarded `gen_syn_flood.py` on an Indian hostel network makes NAC quarantine / accidental PII push **Medium–High** likelihood before mitigations. | Upgrade pre-mitigation risk to **High** (post-mitigation **Low** once Sections G–I controls are implemented). |

---

## Section K: Mandatory Verification Before Public Launch or Live Demo

Before running any non-isolated capture, publishing benchmarks, or tagging `v0.1.0`, the builder must personally verify:
1. **Authoritative Indian Statutory Texts** on India Code (`indiacode.nic.in`) and eGazette (`egazette.gov.in`): exact wording of IT Act Sections **43, 66, 69, 72A** (post-Jan Vishwas Act 2023), DPDP Act Sections **2(t), 3(c), 8(5), 17(2)(b), 44(2)** + **DPDP Rules, 2025** (G.S.R. 846(E), Phase 2 Nov 2026 & Phase 3 May 2027 dates, plus Rule 16/Second Schedule), and Telecommunications Act, 2023 Sections **20, 42, 61–62** + **Lawful Interception Rules, 2024** (G.S.R. 754(E)).
2. **Institutional IT Policies & Counsel:** Obtain and read the current **BMU Acceptable IT Use Policy** (via MAITRI Portal / Registrar) and **IIT Madras CCR AUP** (if using any IITM resources); if ever wishing to capture outside loopback/`netns` on campus for an academic course/project, obtain **written prior authorization** from the University IT Director / Faculty Advisor.
3. **Dataset Terms at Fetch Time:** Confirm current licensing terms on the live dataset landing pages (Wireshark SampleCaptures, MAWI/WIDE, Netresec per-file creator, CIC-IDS2017, UNSW-NB15) before documenting or benchmarking against them.

---

## 5.1 Verify: Concrete Testable Compliance & Safety Checks

| Check ID | Target Component | Verification Command / Assertion | Expected Pass Condition |
|---|---|---|---|
| **V-D20-01** | `scripts/gen_syn_flood.py` | Unit/CLI negative tests passing `--target 8.8.8.8`, `--target 10.10.5.4` (shared RFC 1918), and `--iface wlan0` / `--iface eth0` (physical NIC with default route). | Exit code `!= 0`, **zero packets emitted**, explicit guardrail error printed. Succeeds only with `lo`/`veth*` + `127.0.0.1` or `192.0.2.x` without default route. |
| **V-D20-02** | `nc-parse` / `nc-store` | Feed crafted packet containing HTTP `Authorization: Bearer SECRET123` + DNS `qname = private.internal.test` + real MACs (`aa:bb:cc:dd:ee:ff`) inside 128-byte capture into default pipeline; inspect resulting `.nchr` bytes on disk. | **Zero occurrences** of `SECRET123`, `private.internal.test`, or `aa:bb:cc:dd:ee:ff` anywhere in the `.nchr` segment file. |
| **V-D20-03** | IP Anonymization (`nc-store`) | Unit + property tests over `100_000` distinct IPv4 addresses under `--anonymize=prefix`: check bijectivity, prefix preservation (`common_prefix_len(a,b) == common_prefix_len(anon(a), anon(b))`), zero collisions, and non-reversibility after ephemeral key drop (`zeroize`). | `unique(anon_ips).len() == 100_000`; `FLAG_IP_ANONYMIZED` set in segment header; key buffer reads all zeros post-drop. |
| **V-D20-04** | Retention Ring (`nc-store`) | Write 5 sealed segments of 1 MiB each with `--max-disk-bytes 2MiB`. | Oldest 3 segments automatically unlinked; `disk_used_bytes <= 2MiB` without failing concurrent active `mmap` reader tests. |
| **V-D20-05** | `nc-server` Security Defaults | Start `netchronos serve` with default flags; probe `0.0.0.0` / LAN IP via TCP connect; send `GET /api/flows` and `WS /ws/live` with `Origin: https://evil.example`. | Only `127.0.0.1` accepts TCP connections; cross-origin `Origin` header returns **`403 Forbidden`**. |
| **V-D20-06** | Git Hygiene CI Gate | Run `scripts/check_no_real_pcaps.sh` on staged/tracked tree. | Fails CI if any `.pcap`, `.pcapng`, `.nchr`, or `.key` exists outside allowlisted `testdata/synth_*.pcap` (or if any fixture contains non-RFC5737/non-loopback IPs). |

---

## 5.2 Red-Team: Adversarial Critique of Our Own Controls

1. **Attack: "I tested `gen_syn_flood.py` against a `192.168.1.50` home lab VM using `--allow-lab-subnet`, forgot it was set, and ran it on hostel Wi-Fi (`192.168.x.x`)."**
   - *Gap:* Any static flag like `--allow-lab-subnet` can be reused carelessly in shell history.
   - *Countermeasure:* Even if an explicit override flag exists, **still inspect `/sys/class/net/<iface>/device` and `/proc/net/route`**—hard-refuse physical wireless/ethernet adapters (`wireless/` subdirectory or default gateway `00000000` on that interface) unless an interactive confirmation prompt *plus* non-routed subnet check passes. Better yet, **support only `lo` and virtual `veth*`/`netns` interfaces in `gen_syn_flood.py` v1.**
2. **Attack: "`snaplen = 128` buffers user passwords in RAM even if `nc-store` doesn't write them to disk; crash core dump or `/proc/<pid>/mem` leaks them."**
   - *Gap:* SPSC ring buffer slots hold raw captured slices until overwritten!
   - *Countermeasure:* Zeroize the unused tail / entire slot after `nc-parse` finishes consuming it, disable core dumps (`RLIMIT_CORE = 0` / `PR_SET_DUMPABLE = 0`) during live capture, and allow `--snaplen 68` when IP/TCP options aren't needed.
3. **Attack: "Prefix-preserving Crypto-PAn / `ipcrypt-pfx` leaks identity via semantic/fingerprinting attacks on small captures."**
   - *Gap:* Observing port `53` high-frequency responses + `/24` clustering + timing lets an adversary identify `8.8.8.8`, `1.1.1.1`, or the campus gateway IP even under an ephemeral key.
   - *Countermeasure:* Document honestly in `docs/limitations.md` and README that **IP anonymization is pseudonymization/defense-in-depth, NOT mathematical differential privacy**; provide `--anonymize=unlink` (32-bit keyed Feistel PRP / 128-bit BLAKE3 dictionary) when sharing traces publicly, and never share traces captured from real shared networks.
4. **Attack: "Truncating keyed BLAKE3 to `u32` silently corrupts SYN-flood detection under spoofed flood tests."**
   - *Gap:* At ~77k spoofed source IPs, birthday collisions collapse unrelated attackers into the same flow bucket and falsely inflate per-IP SYN counts.
   - *Countermeasure:* Explicitly ban 32-bit truncated hashes in ADR-D20-02; require **bijective 32-bit mappings** (`ipcrypt-pfx`, Crypto-PAn, or 32-bit keyed Feistel) or **128-bit BLAKE3 block dictionary entries**.
5. **Attack: "WSL2 user copies `C:\Users\...\capture.pcap` or runs native Windows `Npcap` capture on host Wi-Fi while recording the 30-second GIF."**
   - *Gap:* On native Windows, Npcap shows friendly adapter names (`Wi-Fi`) right next to `Adapter for loopback traffic capture`, and one wrong `-i` selection records live hostel multicast/ARP traffic during the demo GIF.
   - *Countermeasure:* Require explicit `--iface` (no silent "pick first non-loopback NIC" auto-selection in `nc-cli`!) and print a prominent startup banner displaying interface name, `promisc` state, `anonymize` mode, and `max-disk-bytes` before starting capture.
6. **Attack: "Pre-commit hook only checks `.pcap` extension, not binary magic bytes—student renames `wifi_dump.bin`."**
   - *Gap:* Extension-based `.gitignore` fails on renamed files.
   - *Countermeasure:* `scripts/check_no_real_pcaps.sh` inspects the first 4 bytes of every committed binary file (`>1 KB`) for `d4c3b2a1`, `a1b2c3d4`, `0a0d0d0a`, and `4e434852` (`NCHR`).

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-D20-01: Header-Only Persisted Schema with Ring-Buffer Scrubbing
- **Status:** Accepted (amends `about.md` Sections 7, 8, 10)
- **Context:** `snaplen = 128` captures up to 74–86 B of L7 payload (DNS `qname`, HTTP headers, early TLS), and `about.md` Section 10 discusses MACs and DNS `qname` parsing despite Section 7 claiming "Headers only."
- **Decision:** Keep `128 B` slot buffer solely for bounded parsing of IPv4/TCP options in RAM; persist **only** `PacketMeta` L3/L4 fields + fixed 12-byte DNS header codes (`qr`, `rcode`) by default. Zeroize consumed ring slots (`zeroize` / `fill(0)`) and gate DNS `qname` or MAC capture behind explicit opt-in flags (`--capture-dns-names`, `--capture-macs`).
- **Alternatives Rejected:** Reducing `snaplen` to `54` (breaks packets with IPv4/TCP options or VLAN tags); persisting raw 128-byte headers (leaks HTTP/DNS PII).
- **Consequences:** Slightly more complex zeroization step on consumer pop (~negligible vs parsing), clean L3/L4 privacy posture, consistent with `PacketMeta` in `about.md`.

### ADR-D20-02: Bijective IP Anonymization (`ipcrypt-pfx` / Crypto-PAn Default, 32-bit Feistel Unlink Option)
- **Status:** Accepted (amends `about.md` Sections 10, 12, 25)
- **Context:** `PacketMeta` uses `u32` IPv4 fields; naive 32-bit truncated keyed BLAKE3 suffers ~50% birthday collisions at ~77k unique IPs, corrupting `nc-flow` and incident detectors. Meanwhile, prefix relationships help subnet-scan detection, whereas public sharing may prefer unlinkability.
- **Decision:** Add `--anonymize <off|prefix|unlink>` (recommended `prefix` for live/shared demos). Implement `prefix` using **`ipcrypt-pfx`** (`draft-denis-ipcrypt`, pure Rust) or AES-128 **Crypto-PAn** with an **ephemeral 256-bit OS-CSPRNG key zeroized on exit** (or explicit `--key-file` outside Git for multi-run correlation), memoized via a small hot-IP cache. Implement `unlink` via a **4-round 32-bit keyed balanced Feistel PRP** (or 128-bit BLAKE3 dictionary tokens in `nc-store` v2). Record `FLAG_IP_ANONYMIZED` in segment headers.
- **Alternatives Rejected:** 32-bit truncated BLAKE3/HMAC (unacceptable birthday collisions); mandatory key persistence (turns anonymization into reversible pseudonymization).
- **Consequences:** Zero IP collisions, `u32` `PacketMeta` remains `Copy` (32 bytes), subnet incident heuristics work identically under `--anonymize=prefix`, and semantic/fingerprinting limits are documented honestly.

### ADR-D20-03: Bounded Flight-Recorder Disk Retention (`max_disk_bytes` & `max_age`)
- **Status:** Accepted (extends `about.md` Sections 12, 30)
- **Context:** `about.md` mentions deleting old segments when disk exceeds a cap but omits concrete CLI defaults and reader-safety semantics.
- **Decision:** Enforce mandatory defaults in `nc-cli` / `nc-store`: `--max-disk-bytes 2GiB` and `--max-age 24h`, rotating segments every `128 MiB` or `10 min`. Evict oldest sealed segments using refcounted `Arc<SegmentHandle>` so active `mmap` queries never crash on unlink.
- **Alternatives Rejected:** Unbounded append-only storage (risks disk exhaustion and indefinite personal metadata retention).
- **Consequences:** True flight-recorder semantics; predictable storage footprint; telemetry exposed via `/api/status`.

### ADR-D20-04: Loopback-Only Server Bind, Origin Guard & Least-Privilege Capture
- **Status:** Accepted (amends `about.md` Sections 8, 15, 27)
- **Context:** Deferring authentication to Stretch #11 exposes live/stored traffic metadata on shared campus/hostel Wi-Fi if `nc-server` binds `0.0.0.0`, or to malicious browser tabs via CSWSH. `cap_net_admin` is unnecessary for non-promiscuous capture.
- **Decision:** Default `nc-server` bind to **`127.0.0.1`**; require `--unsafe-bind-all --auth-token` for non-loopback binds; validate `Host` and `Origin` headers on `/api/*` and `/ws/live` in v1 Core. Keep **`promisc = false` default**, require explicit `--iface` (no silent NIC auto-pick), and document `cap_net_raw=eip` only (without `cap_net_admin`).
- **Alternatives Rejected:** Leaving `0.0.0.0` default or postponing origin checks to Stretch #11.
- **Consequences:** Zero passive LAN exposure or cross-tab WebSocket snooping out of the box.

### ADR-D20-05: Traffic Generator Safety Interlocks & Zero-PII Git Hygiene
- **Status:** Accepted (amends `about.md` Sections 17, 18, 22, 23, 26)
- **Context:** Shipping an unrestricted `scapy` SYN flood script plus instructing `sudo tcpdump -i any -w testdata/sample.pcap -c 20000` in a checked-in fixture folder creates severe campus AUP / IT Act / PII-leak risks.
- **Decision:** Hard-restrict `scripts/gen_syn_flood.py` to `lo` / virtual `veth*` interfaces with no default route, targeting only `127.0.0.0/8` or RFC 5737/2544 lab subnets (blocking both public IPs and shared RFC 1918 subnets) with hard PPS/duration caps. Ignore all `.pcap`/`.pcapng`/`.nchr`/`.key` in `.gitignore` except `testdata/synth_*.pcap`, add a magic-byte CI check, provide external `scripts/fetch_datasets.sh` honoring dataset licenses (never bundling UNSW-NB15 or CAIDA), and embed the Legal/Privacy Notice in `README.md`.
- **Alternatives Rejected:** Relying solely on a README warning ("attack only your own network").
- **Consequences:** Safe public portfolio repo, reproducible `ip netns` demo without touching campus Wi-Fi, and verifiable license compliance across all public datasets.
