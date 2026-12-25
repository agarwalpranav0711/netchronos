//! S1..S9 false-positive and incident recall harness (`D14` §F-I).

use nc_engine::detect::{
    CaptureVisibility, DetectEngine, DetectorConfig, IncidentKind, IncidentRecord, Severity,
};
use nc_engine::flow::FlowTable;
use nc_parse::{LinkType, ParseOutcome, TcpOpts, parse_packet_full};
use std::net::Ipv4Addr;

#[allow(clippy::too_many_arguments)]
fn mk_tcp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload_len: usize,
) -> Vec<u8> {
    let mut f = vec![0u8; 54 + payload_len];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_tot = (40 + payload_len) as u16;
    f[16..18].copy_from_slice(&ip_tot.to_be_bytes());
    f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    f[22] = 64;
    f[23] = 6;
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);
    f[34..36].copy_from_slice(&sport.to_be_bytes());
    f[36..38].copy_from_slice(&dport.to_be_bytes());
    f[38..42].copy_from_slice(&seq.to_be_bytes());
    f[42..46].copy_from_slice(&ack.to_be_bytes());
    f[46] = 0x50;
    f[47] = flags;
    f[48..50].copy_from_slice(&64_240u16.to_be_bytes());
    f
}

fn push_hs(
    pkts: &mut Vec<(u64, Vec<u8>)>,
    t0: u64,
    cli: [u8; 4],
    srv: [u8; 4],
    sport: u16,
    dport: u16,
    syn_seq: u32,
) -> u64 {
    pkts.push((
        t0,
        mk_tcp_frame(cli, srv, sport, dport, syn_seq, 0, 0x02, 0),
    ));
    pkts.push((
        t0 + 500,
        mk_tcp_frame(srv, cli, dport, sport, 5000, syn_seq + 1, 0x12, 0),
    ));
    pkts.push((
        t0 + 1_000,
        mk_tcp_frame(cli, srv, sport, dport, syn_seq + 1, 5001, 0x10, 0),
    ));
    t0 + 1_500
}

fn run_pkts(mut pkts: Vec<(u64, Vec<u8>)>) -> (Vec<IncidentRecord>, CaptureVisibility) {
    pkts.sort_by_key(|(t, _)| *t);
    let mut ft = FlowTable::new();
    let mut det = DetectEngine::new(DetectorConfig::default());
    for (ts, frame) in pkts {
        let mut dns = None;
        let mut opts = TcpOpts::default();
        if let ParseOutcome::Parsed(meta) = parse_packet_full(
            ts,
            frame.len() as u32,
            LinkType::Ethernet,
            &frame,
            &mut dns,
            &mut opts,
        ) {
            let outcome = ft.process(&meta, &opts);
            det.push_packet(&meta, &outcome);
        }
    }
    let mode = det.capture_mode();
    (det.finish(), mode)
}

#[test]
fn s1_benign_suite_produces_zero_warn_incidents_over_120s() {
    let mut pkts = Vec::new();
    let base = 1_766_600_000_000_000u64;
    let srv = [192, 0, 2, 10];
    let bulk_cli = [198, 51, 100, 1];
    let nat_ip = [198, 51, 100, 99];
    let mut rsync_seq = 10_000u32;
    push_hs(&mut pkts, base, bulk_cli, srv, 33000, 873, rsync_seq - 1);

    for s in 0..120u64 {
        let t_s = base + s * 1_000_000;
        // 1. Paced rsync bulk (~1.4 MB/s, tiny ~1% single retx)
        for j in 0..150u64 {
            let ts = t_s + j * 6_500;
            pkts.push((
                ts,
                mk_tcp_frame(srv, bulk_cli, 873, 33000, rsync_seq, 10001, 0x18, 1200),
            ));
            if j % 5 == 0 {
                pkts.push((
                    ts + 400,
                    mk_tcp_frame(bulk_cli, srv, 33000, 873, 10001, rsync_seq + 1200, 0x10, 0),
                ));
            }
            rsync_seq = rsync_seq.wrapping_add(1200);
        }
        if s % 10 == 3 {
            pkts.push((
                t_s + 500_000,
                mk_tcp_frame(
                    srv,
                    bulk_cli,
                    873,
                    33000,
                    rsync_seq.wrapping_sub(1200),
                    10001,
                    0x18,
                    1200,
                ),
            ));
        }
        // 2. Browser fan-out + NAT (completed handshakes)
        for k in 0..12u64 {
            let port = 40000 + ((s * 12 + k) % 20000) as u16;
            let tk = push_hs(&mut pkts, t_s + k * 50_000, nat_ip, srv, port, 443, 2000);
            pkts.push((
                tk + 500,
                mk_tcp_frame(nat_ip, srv, port, 443, 2001, 5001, 0x18, 120),
            ));
        }
        // 3. Periodic health checks every 2s
        if s % 2 == 0 {
            for p in 0..3u16 {
                let th = push_hs(
                    &mut pkts,
                    t_s + u64::from(p) * 10_000,
                    [198, 51, 100, 2],
                    srv,
                    55000 + p,
                    8080,
                    100,
                );
                pkts.push((
                    th + 200,
                    mk_tcp_frame([198, 51, 100, 2], srv, 55000 + p, 8080, 101, 5001, 0x04, 0),
                ));
            }
        }
        // 4. Happy-Eyeballs RSTs after SYN-ACK (< 10/s)
        for e in 0..4u64 {
            let ep = 56000 + ((s * 4 + e) % 1000) as u16;
            let te = t_s + 800_000 + e * 5_000;
            pkts.push((
                te,
                mk_tcp_frame([198, 51, 100, 3], srv, ep, 443, 500, 0, 0x02, 0),
            ));
            pkts.push((
                te + 400,
                mk_tcp_frame(srv, [198, 51, 100, 3], 443, ep, 7000, 501, 0x12, 0),
            ));
            pkts.push((
                te + 800,
                mk_tcp_frame([198, 51, 100, 3], srv, ep, 443, 501, 7001, 0x04, 0),
            ));
        }
    }

    let (incs, mode) = run_pkts(pkts);
    assert_eq!(mode, CaptureVisibility::Bidirectional);
    let warn_plus: Vec<&IncidentRecord> = incs
        .iter()
        .filter(|i| i.severity >= Severity::Warn)
        .collect();
    assert!(
        warn_plus.is_empty(),
        "S1 benign triggered Warn+ incidents: {warn_plus:?}"
    );
}

#[test]
fn s2_syn_flood_single_incident_start_accurate_and_offender_attributed() {
    let mut pkts = Vec::new();
    let base = 1_766_601_000_000_000u64;
    let srv = [192, 0, 2, 10];
    let top_att = [203, 0, 113, 99];
    for s in 0..30u64 {
        let t_s = base + s * 1_000_000;
        for c in 0..15u64 {
            push_hs(
                &mut pkts,
                t_s + c * 40_000,
                [198, 51, 100, 10 + (c % 5) as u8],
                srv,
                30000 + (c + s * 15) as u16,
                443,
                1000,
            );
        }
        if (10..18).contains(&s) {
            for a in 0..300u32 {
                let att = if a < 200 {
                    top_att
                } else {
                    [203, 0, 113, 1 + (a % 10) as u8]
                };
                pkts.push((
                    t_s + u64::from(a) * 3_000,
                    mk_tcp_frame(
                        att,
                        srv,
                        20000 + (a % 10000) as u16,
                        443,
                        9000 + a,
                        0,
                        0x02,
                        0,
                    ),
                ));
            }
        }
    }
    let (incs, _) = run_pkts(pkts);
    let syn_incs: Vec<&IncidentRecord> = incs
        .iter()
        .filter(|i| i.kind == IncidentKind::SynFlood)
        .collect();
    assert_eq!(syn_incs.len(), 1, "expected 1 SynFlood, got {syn_incs:?}");
    let inc = syn_incs[0];
    assert!((inc.start_ts_us as i128 - (base + 10_000_000) as i128).abs() <= 1_000_000);
    assert_eq!(inc.offenders[0].ip_u32, u32::from(Ipv4Addr::from(top_att)));
}

#[test]
fn s3_rst_storm_and_s4_retx_spike_and_s5_microburst_and_s6_merge() {
    // S3: RST storm
    let mut p3 = Vec::new();
    let b3 = 1_766_602_000_000_000u64;
    let srv = [192, 0, 2, 10];
    for s in 0..25u64 {
        let t_s = b3 + s * 1_000_000;
        for c in 0..40u32 {
            p3.push((
                t_s + u64::from(c) * 20_000,
                mk_tcp_frame(
                    [198, 51, 100, 20],
                    srv,
                    41000,
                    443,
                    1000 + s as u32 * 4000 + c * 100,
                    1,
                    0x10,
                    100,
                ),
            ));
        }
        if (10..15).contains(&s) {
            for r in 0..80u32 {
                p3.push((
                    t_s + u64::from(r) * 10_000,
                    mk_tcp_frame(
                        srv,
                        [198, 51, 100, 20],
                        443,
                        41000 + (r % 20) as u16,
                        5000 + r,
                        1001,
                        0x14,
                        0,
                    ),
                ));
            }
        }
    }
    let (i3, _) = run_pkts(p3);
    assert_eq!(
        i3.iter()
            .filter(|i| i.kind == IncidentKind::RstStorm)
            .count(),
        1
    );

    // S4: Retransmit spike
    let mut p4 = Vec::new();
    let b4 = 1_766_603_000_000_000u64;
    let cli = [198, 51, 100, 30];
    push_hs(&mut p4, b4, cli, srv, 42000, 443, 999);
    let mut seq = 1000u32;
    for s in 0..25u64 {
        let t_s = b4 + s * 1_000_000;
        for j in 0..100u64 {
            let ts = t_s + j * 9_000;
            p4.push((
                ts,
                mk_tcp_frame(cli, srv, 42000, 443, seq, 5001, 0x18, 1200),
            ));
            if (10..15).contains(&s) && j % 5 == 0 {
                p4.push((
                    ts + 120_000,
                    mk_tcp_frame(cli, srv, 42000, 443, seq, 5001, 0x18, 1200),
                ));
            }
            seq += 1200;
        }
    }
    let (i4, _) = run_pkts(p4);
    assert_eq!(
        i4.iter()
            .filter(|i| i.kind == IncidentKind::RetransmitSpike)
            .count(),
        1
    );

    // S5: Microburst
    let mut p5 = Vec::new();
    let b5 = 1_766_604_000_000_000u64;
    let mut seq5 = 1000u32;
    for s in 0..20u64 {
        let t_s = b5 + s * 1_000_000;
        for j in 0..50u64 {
            p5.push((
                t_s + j * 20_000,
                mk_tcp_frame(cli, srv, 43000, 443, seq5, 1, 0x18, 200),
            ));
            seq5 += 200;
        }
        if s == 10 {
            for b in 0..600u64 {
                p5.push((
                    t_s + 500_000 + b * 8,
                    mk_tcp_frame(cli, srv, 43000, 443, seq5, 1, 0x18, 1200),
                ));
                seq5 += 1200;
            }
        }
    }
    let (i5, _) = run_pkts(p5);
    assert_eq!(
        i5.iter()
            .filter(|i| i.kind == IncidentKind::Microburst)
            .count(),
        1
    );

    // S6: 1.5s pause inside SYN flood merges into ONE incident
    let mut p6 = Vec::new();
    let b6 = 1_766_605_000_000_000u64;
    for s in 0..30u64 {
        let t_s = b6 + s * 1_000_000;
        for c in 0..15u64 {
            push_hs(
                &mut p6,
                t_s + c * 40_000,
                [198, 51, 100, 11],
                srv,
                (31000 + c + s * 15) as u16,
                443,
                1000,
            );
        }
        if matches!(s, 8 | 9 | 10 | 11 | 13 | 14 | 15 | 16) {
            let start_off = if s == 13 { 500_000 } else { 0 };
            let cnt = if s == 11 || s == 13 { 150 } else { 300 };
            for a in 0..cnt {
                p6.push((
                    t_s + start_off + u64::from(a) * 2_000,
                    mk_tcp_frame(
                        [203, 0, 113, 10 + (a % 200) as u8],
                        srv,
                        21000 + (a % 9000) as u16,
                        443,
                        8000 + a,
                        0,
                        0x02,
                        0,
                    ),
                ));
            }
        }
    }
    let (i6, _) = run_pkts(p6);
    assert_eq!(
        i6.iter()
            .filter(|i| i.kind == IncidentKind::SynFlood)
            .count(),
        1
    );
}

#[test]
fn s7_oneway_s8_capture_drop_and_s9_short_warmup_floor() {
    // S7: one-way client->server benign -> 0 SynFlood, mode == UnidirectionalDegraded
    let mut p7 = Vec::new();
    let b7 = 1_766_606_000_000_000u64;
    let cli = [198, 51, 100, 77];
    let srv = [192, 0, 2, 50];
    for s in 0..25u64 {
        let t_s = b7 + s * 1_000_000;
        for c in 0..25u64 {
            let sp = 45000 + ((s * 25 + c) % 10000) as u16;
            p7.push((
                t_s + c * 30_000,
                mk_tcp_frame(cli, srv, sp, 443, 1000, 0, 0x02, 0),
            ));
            p7.push((
                t_s + c * 30_000 + 2_000,
                mk_tcp_frame(cli, srv, sp, 443, 1001, 500, 0x18, 300),
            ));
            p7.push((
                t_s + c * 30_000 + 8_000,
                mk_tcp_frame(cli, srv, sp, 443, 1301, 900, 0x11, 0),
            ));
        }
    }
    let (i7, mode7) = run_pkts(p7);
    assert_eq!(mode7, CaptureVisibility::UnidirectionalDegraded);
    assert_eq!(
        i7.iter()
            .filter(|i| i.kind == IncidentKind::SynFlood)
            .count(),
        0
    );

    // S8: CaptureDrop injected
    let mut det = DetectEngine::new(DetectorConfig::default());
    det.push_drops(1_766_607_000_000_000, 5);
    det.push_drops(1_766_607_006_000_000, 0);
    let i8 = det.finish();
    assert_eq!(
        i8.iter()
            .filter(|i| i.kind == IncidentKind::CaptureDrop)
            .count(),
        1
    );

    // S9: 3-second flood with zero calm preamble -> fires via WarmupFloor
    let mut p9 = Vec::new();
    let b9 = 1_766_608_000_000_000u64;
    for s in 0..3u64 {
        let t_s = b9 + s * 1_000_000;
        for a in 0..550u32 {
            p9.push((
                t_s + u64::from(a) * 1_500,
                mk_tcp_frame(
                    [203, 0, 113, 1 + (a % 250) as u8],
                    [192, 0, 2, 60],
                    22000 + (a % 15000) as u16,
                    443,
                    4000 + a,
                    0,
                    0x02,
                    0,
                ),
            ));
        }
    }
    let (i9, _) = run_pkts(p9);
    let s9_syn: Vec<&IncidentRecord> = i9
        .iter()
        .filter(|i| i.kind == IncidentKind::SynFlood)
        .collect();
    assert_eq!(s9_syn.len(), 1);
    assert_eq!(s9_syn[0].capture_mode, CaptureVisibility::WarmupFloor);
}
