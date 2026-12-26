//! Deterministic in-process synthetic `.pcap` generator for zero-setup `netchronos demo`.
//!
//! Uses strictly RFC 5737 TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`,
//! `203.0.113.0/24`) and locally-administered MACs so demo launches require zero external files
//! and never contain real host/network data.

const DEMO_BASE_TS_US: u64 = 1_766_534_400_000_000;

struct Lcg(u64);

impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
}

fn push_pcap_rec(out: &mut Vec<u8>, ts_us: u64, wire_len: u32, frame: &[u8]) {
    let sec = (ts_us / 1_000_000) as u32;
    let usec = (ts_us % 1_000_000) as u32;
    out.extend_from_slice(&sec.to_le_bytes());
    out.extend_from_slice(&usec.to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(&wire_len.max(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(frame);
}

struct TcpFrameSpec {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
}

fn mk_tcp_frame(spec: TcpFrameSpec) -> (Vec<u8>, u32) {
    let wire_len = 54 + spec.payload_len;
    let cap_len = if spec.payload_len <= 120 {
        wire_len
    } else {
        74
    };
    let mut f = vec![0u8; cap_len];
    f[0..6].copy_from_slice(&[0x02, 0x00, 0x5E, 0x00, 0x02, 0x01]);
    f[6..12].copy_from_slice(&[0x02, 0x00, 0x5E, 0x00, 0x01, 0x01]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_tot = (40 + spec.payload_len) as u16;
    f[16..18].copy_from_slice(&ip_tot.to_be_bytes());
    f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    f[22] = 64;
    f[23] = 6;
    f[26..30].copy_from_slice(&spec.src_ip);
    f[30..34].copy_from_slice(&spec.dst_ip);
    f[34..36].copy_from_slice(&spec.sport.to_be_bytes());
    f[36..38].copy_from_slice(&spec.dport.to_be_bytes());
    f[38..42].copy_from_slice(&spec.seq.to_be_bytes());
    f[42..46].copy_from_slice(&spec.ack.to_be_bytes());
    f[46] = 0x50;
    f[47] = spec.flags;
    f[48..50].copy_from_slice(&64_240u16.to_be_bytes());
    (f, wire_len as u32)
}

fn mk_udp_dns_query(src_ip: [u8; 4], dst_ip: [u8; 4], sport: u16, tx_id: u16) -> Vec<u8> {
    // Minimal 12B DNS header + `example.com` query
    let qname = b"\x07example\x03com\x00\x00\x01\x00\x01";
    let dns_len = 12 + qname.len();
    let udp_len = 8 + dns_len;
    let ip_tot = (20 + udp_len) as u16;
    let mut f = vec![0u8; 14 + ip_tot as usize];
    f[0..6].copy_from_slice(&[0x02, 0x00, 0x5E, 0x00, 0x02, 0x02]);
    f[6..12].copy_from_slice(&[0x02, 0x00, 0x5E, 0x00, 0x01, 0x02]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&ip_tot.to_be_bytes());
    f[22] = 64;
    f[23] = 17;
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);
    f[34..36].copy_from_slice(&sport.to_be_bytes());
    f[36..38].copy_from_slice(&53u16.to_be_bytes());
    f[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
    f[42..44].copy_from_slice(&tx_id.to_be_bytes());
    f[44..46].copy_from_slice(&0x0100u16.to_be_bytes());
    f[46..48].copy_from_slice(&1u16.to_be_bytes());
    f[54..54 + qname.len()].copy_from_slice(qname);
    f
}

/// Generates a deterministic ~55 s RFC 5737 `.pcap` containing calm TCP/UDP/DNS traffic plus
/// four distinct incidents: Microburst (`+10s`), SYN Flood (`+22..28s`), RST Storm (`+35..38s`),
/// and Retransmission Spike (`+44..49s`).
pub fn generate_demo_pcap_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * 1024 * 1024);
    // Classic little-endian microsecond Ethernet pcap header (snaplen 240)
    out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&240u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());

    let mut rng = Lcg(0x2026_1226_CAFE_BEEF);
    let srv = [192, 0, 2, 20];
    let dns_srv = [192, 0, 2, 53];
    let cli_bulk = [198, 51, 100, 10];
    let mut bulk_seq = 100_000u32;

    for sec in 0..55u64 {
        let t_sec = DEMO_BASE_TS_US + sec * 1_000_000;
        let mut sec_pkts: Vec<(u64, u32, Vec<u8>)> = Vec::with_capacity(2048);

        // Calm background: completed handshakes + steady bulk flow + periodic DNS
        for i in 0..12u64 {
            let cli = [198, 51, 100, 20 + (i % 6) as u8];
            let sp = 40_000 + ((sec * 12 + i) % 15_000) as u16;
            let t0 = t_sec + i * 75_000;
            let (syn, syn_w) = mk_tcp_frame(TcpFrameSpec {
                src_ip: cli,
                dst_ip: srv,
                sport: sp,
                dport: 443,
                seq: 1_000,
                ack: 0,
                flags: 0x02,
                payload_len: 0,
            });
            let (sa, sa_w) = mk_tcp_frame(TcpFrameSpec {
                src_ip: srv,
                dst_ip: cli,
                sport: 443,
                dport: sp,
                seq: 5_000,
                ack: 1_001,
                flags: 0x12,
                payload_len: 0,
            });
            let (ack, ack_w) = mk_tcp_frame(TcpFrameSpec {
                src_ip: cli,
                dst_ip: srv,
                sport: sp,
                dport: 443,
                seq: 1_001,
                ack: 5_001,
                flags: 0x10,
                payload_len: 0,
            });
            let (data, data_w) = mk_tcp_frame(TcpFrameSpec {
                src_ip: cli,
                dst_ip: srv,
                sport: sp,
                dport: 443,
                seq: 1_001,
                ack: 5_001,
                flags: 0x18,
                payload_len: 120,
            });
            sec_pkts.push((t0, syn_w, syn));
            sec_pkts.push((t0 + 1_500, sa_w, sa));
            sec_pkts.push((t0 + 3_000, ack_w, ack));
            sec_pkts.push((t0 + 4_000, data_w, data));
        }

        // Steady bulk connection (header-only snaplen-trimmed frames: incl_len=74, wire_len=1454)
        for j in 0..40u64 {
            let t0 = t_sec + j * 14_000 + 2_000;
            let (f, w) = mk_tcp_frame(TcpFrameSpec {
                src_ip: cli_bulk,
                dst_ip: srv,
                sport: 50_000,
                dport: 443,
                seq: bulk_seq,
                ack: 5_001,
                flags: 0x18,
                payload_len: 1400,
            });
            sec_pkts.push((t0, w, f));
            bulk_seq = bulk_seq.wrapping_add(1400);
        }

        // Background UDP DNS query
        let dns = mk_udp_dns_query(cli_bulk, dns_srv, 52_000 + (sec % 100) as u16, sec as u16);
        sec_pkts.push((t_sec + 12_000, dns.len() as u32, dns));

        // Incident 1 (t=+10s): 8 ms microburst (1,600 packets)
        if sec == 10 {
            for k in 0..1_600u64 {
                let ts = t_sec + 320_000 + k * 5;
                let (f, w) = mk_tcp_frame(TcpFrameSpec {
                    src_ip: [198, 51, 100, 88],
                    dst_ip: srv,
                    sport: 48_500,
                    dport: 443,
                    seq: 800_000 + (k as u32) * 1400,
                    ack: 5_001,
                    flags: 0x18,
                    payload_len: 1400,
                });
                sec_pkts.push((ts, w, f));
            }
        }

        // Incident 2 (t=+22..28s): SYN flood from 203.0.113.55 + distributed peers
        if (22..28).contains(&sec) {
            for a in 0..500u64 {
                let ts = t_sec + a * 1_800 + u64::from(rng.next_u32() % 400);
                let src_last = if a % 3 == 0 { 55 } else { 10 + (a % 120) as u8 };
                let (f, w) = mk_tcp_frame(TcpFrameSpec {
                    src_ip: [203, 0, 113, src_last],
                    dst_ip: srv,
                    sport: 20_000 + (a % 25_000) as u16,
                    dport: 443,
                    seq: 900_000 + a as u32,
                    ack: 0,
                    flags: 0x02,
                    payload_len: 0,
                });
                sec_pkts.push((ts, w, f));
            }
        }

        // Incident 3 (t=+35..38s): RST storm
        if (35..38).contains(&sec) {
            for r in 0..160u64 {
                let ts = t_sec + r * 5_500;
                let (f, w) = mk_tcp_frame(TcpFrameSpec {
                    src_ip: [198, 51, 100, 40],
                    dst_ip: srv,
                    sport: 31_000 + (r % 2_000) as u16,
                    dport: 443,
                    seq: 1,
                    ack: 0,
                    flags: 0x04,
                    payload_len: 0,
                });
                sec_pkts.push((ts, w, f));
            }
        }

        // Incident 4 (t=+44..49s): TCP Retransmission spike (repeated seq on established bulk flow)
        if (44..49).contains(&sec) {
            let retx_base = bulk_seq.wrapping_sub(28_000);
            for k in 0..40u64 {
                let ts = t_sec + 600_000 + k * 8_000;
                let s = retx_base.wrapping_add(((k % 5) as u32) * 1400);
                let (f, w) = mk_tcp_frame(TcpFrameSpec {
                    src_ip: cli_bulk,
                    dst_ip: srv,
                    sport: 50_000,
                    dport: 443,
                    seq: s,
                    ack: 5_001,
                    flags: 0x18,
                    payload_len: 1400,
                });
                sec_pkts.push((ts, w, f));
            }
        }

        sec_pkts.sort_by_key(|p| p.0);
        for (ts, w, f) in sec_pkts {
            push_pcap_rec(&mut out, ts, w, &f);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::generate_demo_pcap_bytes;
    use nc_engine::detect::IncidentKind;
    use nc_engine::pipeline::{PipelineConfig, spawn_memory_pcap_pipeline};

    #[test]
    fn demo_generator_triggers_all_four_incident_kinds_with_zero_malformed() {
        let bytes = generate_demo_pcap_bytes();
        let store = std::env::temp_dir().join(format!("nc_demo_test_{}.nchr", std::process::id()));
        let mut h = spawn_memory_pcap_pipeline(
            bytes,
            "demo",
            PipelineConfig::for_replay(std::path::PathBuf::new(), store.clone()),
        )
        .expect("spawn demo pipeline");
        let snap = h.wait().expect("wait demo");
        assert!(snap.error.is_none());
        assert_eq!(snap.mode, "demo");
        assert_eq!(snap.counters.malformed_total(), 0);
        assert!(snap.counters.parsed_ok > 5_000);

        let kinds: Vec<IncidentKind> = snap.incidents.iter().map(|i| i.kind).collect();
        assert!(
            kinds.contains(&IncidentKind::Microburst),
            "missing Microburst: {kinds:?}"
        );
        assert!(
            kinds.contains(&IncidentKind::SynFlood),
            "missing SynFlood: {kinds:?}"
        );
        assert!(
            kinds.contains(&IncidentKind::RstStorm),
            "missing RstStorm: {kinds:?}"
        );
        assert!(
            kinds.contains(&IncidentKind::RetransmitSpike),
            "missing RetransmitSpike: {kinds:?}"
        );

        let _ = std::fs::remove_file(&store);
        let _ = std::fs::remove_file(store.with_extension("nagg"));
        let _ = std::fs::remove_file(store.with_extension("nflw"));
        let _ = std::fs::remove_file(store.with_extension("ninc"));
    }
}
