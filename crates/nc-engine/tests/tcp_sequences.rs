//! Scripted TCP packet-sequence verification (`D04` §J), `proptest` invariants, and SYN flood eviction tests.

use nc_engine::flow::{
    FlowTable, TCP_ACK, TCP_FIN, TCP_SYN, TcpPacketClass, derived_flags, seq_lt,
};
use nc_parse::{LinkType, PacketMeta, ParseOutcome, TcpOpts, meta_flags, parse_packet_full};
use proptest::prelude::*;

const CLIENT_IP: u32 = 0xC633_640A; // 198.51.100.10
const SERVER_IP: u32 = 0xC000_020A; // 192.0.2.10
const CLIENT_PORT: u16 = 50_000;
const SERVER_PORT: u16 = 443;

fn tcp_meta(
    ts_us: u64,
    dir: usize,
    seq: u32,
    ack: u32,
    tcp_flags: u8,
    payload_len: u32,
    window: u16,
) -> PacketMeta {
    let (src_ip, src_port, dst_ip, dst_port) = if dir == 0 {
        (CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT)
    } else {
        (SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT)
    };
    PacketMeta {
        ts_us,
        wire_len: 54 + payload_len,
        payload_len,
        src_ip,
        dst_ip,
        seq,
        ack,
        cap_len: 54,
        src_port,
        dst_port,
        window,
        vlan_id: 0,
        proto: 6,
        tcp_flags,
        ttl: 64,
        meta_flags: 0,
        dns_rcode: 0,
        ip_flags: 0x02,
    }
}

#[test]
fn d04_test1_handshake_data_delayed_ack_and_karn_exclusion() {
    let mut ft = FlowTable::new();
    let opts = TcpOpts::default();

    // 1. SYN
    let o1 = ft.process(&tcp_meta(0, 0, 1000, 0, TCP_SYN, 0, 64240), &opts);
    assert_eq!(o1.class, TcpPacketClass::Normal);
    assert_eq!(o1.rtt_sample_us, None);

    // 2. SYN|ACK (+12 ms)
    let o2 = ft.process(
        &tcp_meta(12_000, 1, 5000, 1001, TCP_SYN | TCP_ACK, 0, 65535),
        &opts,
    );
    assert_eq!(o2.class, TcpPacketClass::Normal);

    // 3. Handshake ACK (+1 ms -> iRTT = 13_000 us)
    let o3 = ft.process(&tcp_meta(13_000, 0, 1001, 5001, TCP_ACK, 0, 64240), &opts);
    assert_eq!(o3.class, TcpPacketClass::Normal);
    assert_eq!(o3.rtt_sample_us, Some(13_000));
    let summary = ft.active_slot_by_id(o1.flow_id).unwrap();
    assert_eq!(summary.syn_to_synack_us, Some(12_000));
    assert_eq!(summary.synack_to_ack_us, Some(1_000));
    assert_eq!(summary.irtt_us, Some(13_000));
    assert_eq!(summary.srtt_us, Some(13_000.0));

    // 4. Data segment [1001..1101) arms probe
    let o4 = ft.process(&tcp_meta(20_000, 0, 1001, 5001, TCP_ACK, 100, 64240), &opts);
    assert_eq!(o4.class, TcpPacketClass::Normal);

    // 5. Delayed ACK at 60_000 -> 40_000 us sample
    let o5 = ft.process(&tcp_meta(60_000, 1, 5001, 1101, TCP_ACK, 0, 65535), &opts);
    assert_eq!(o5.class, TcpPacketClass::Normal);
    assert_eq!(o5.rtt_sample_us, Some(40_000));
    let srtt_before_retx = ft.active_slot_by_id(o1.flow_id).unwrap().srtt_us.unwrap();

    // 6. Data segment [1101..1301) arms probe
    let o6 = ft.process(
        &tcp_meta(100_000, 0, 1101, 5001, TCP_ACK, 200, 64240),
        &opts,
    );
    assert_eq!(o6.class, TcpPacketClass::Normal);

    // 7. Retransmission taints probe (Karn's rule!)
    let o7 = ft.process(
        &tcp_meta(300_000, 0, 1101, 5001, TCP_ACK, 200, 64240),
        &opts,
    );
    assert_eq!(o7.class, TcpPacketClass::Retransmit);
    assert_ne!(o7.derived_flags & derived_flags::RETX, 0);

    // 8. ACK for retransmitted range MUST NOT update SRTT
    let o8 = ft.process(&tcp_meta(315_000, 1, 5001, 1301, TCP_ACK, 0, 65535), &opts);
    assert_eq!(o8.class, TcpPacketClass::Normal);
    assert_eq!(o8.rtt_sample_us, None);
    let srtt_after = ft.active_slot_by_id(o1.flow_id).unwrap().srtt_us.unwrap();
    assert!((srtt_after - srtt_before_retx).abs() < 1e-6);
}

#[test]
fn d04_test2_tcp_keepalive_0_and_1_byte_and_keepalive_ack() {
    let mut ft = FlowTable::new();
    let opts = TcpOpts::default();

    // Establish stream: dir0 max_seq_end = 2001, dir1 ack=2001 win=65535
    let _ = ft.process(&tcp_meta(1_000, 0, 1001, 5001, TCP_ACK, 1000, 64240), &opts);
    let o_ack = ft.process(&tcp_meta(2_000, 1, 5001, 2001, TCP_ACK, 0, 65535), &opts);
    assert_eq!(o_ack.class, TcpPacketClass::Normal);

    // 1. 0-byte keepalive (seq = 2000 = 2001 - 1)
    let o1 = ft.process(
        &tcp_meta(10_000_000, 0, 2000, 5001, TCP_ACK, 0, 64240),
        &opts,
    );
    assert_eq!(o1.class, TcpPacketClass::KeepAlive);
    assert_ne!(o1.derived_flags & derived_flags::KEEPALIVE, 0);

    // 2. Keepalive ACK (must NOT increment dup_acks)
    let o2 = ft.process(
        &tcp_meta(10_010_000, 1, 5001, 2001, TCP_ACK, 0, 65535),
        &opts,
    );
    assert_eq!(o2.class, TcpPacketClass::KeepAliveAck);

    // 3. RFC 1122 1-byte garbage keepalive (seq = 2000, len = 1 -> NOT Retransmit)
    let o3 = ft.process(
        &tcp_meta(20_000_000, 0, 2000, 5001, TCP_ACK, 1, 64240),
        &opts,
    );
    assert_eq!(o3.class, TcpPacketClass::KeepAlive);

    // 4. Keepalive ACK
    let o4 = ft.process(
        &tcp_meta(20_010_000, 1, 5001, 2001, TCP_ACK, 0, 65535),
        &opts,
    );
    assert_eq!(o4.class, TcpPacketClass::KeepAliveAck);

    let summary = ft.active_slot_by_id(o1.flow_id).unwrap();
    assert_eq!(summary.total_retx(), 0);
    assert_eq!(summary.total_dupacks(), 0);
}

#[test]
fn d04_test3_out_of_order_vs_retransmit_timing_and_irtt_threshold() {
    let mut ft = FlowTable::new();
    let opts = TcpOpts::default();

    // Handshake with iRTT = 10_000 us
    let _ = ft.process(&tcp_meta(0, 0, 1999, 0, TCP_SYN, 0, 64240), &opts);
    let _ = ft.process(
        &tcp_meta(8_000, 1, 4999, 2000, TCP_SYN | TCP_ACK, 0, 65535),
        &opts,
    );
    let _ = ft.process(&tcp_meta(10_000, 0, 2000, 5000, TCP_ACK, 0, 64240), &opts);

    // Packet [2000..3000) then out-of-order [4000..5000) then [3000..4000) within 1ms (< 10ms iRTT)
    let _ = ft.process(
        &tcp_meta(100_000, 0, 2000, 5000, TCP_ACK, 1000, 64240),
        &opts,
    );
    let o_gap = ft.process(
        &tcp_meta(100_500, 0, 4000, 5000, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_ne!(o_gap.derived_flags & derived_flags::CAPTURE_GAP, 0);

    let o_ooo = ft.process(
        &tcp_meta(101_500, 0, 3000, 5000, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_eq!(o_ooo.class, TcpPacketClass::OutOfOrder);
    assert_ne!(o_ooo.derived_flags & derived_flags::OOO, 0);

    // Late negative control (> 10ms iRTT) -> Retransmit
    let o_retx = ft.process(
        &tcp_meta(250_000, 0, 3000, 5000, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_eq!(o_retx.class, TcpPacketClass::Retransmit);

    let summary = ft.active_slot_by_id(o_ooo.flow_id).unwrap();
    assert_eq!(summary.total_ooo(), 1);
    assert_eq!(summary.total_retx(), 1);
}

#[test]
fn d04_test4_and_test5_dupack_window_update_sack_and_fast_retransmit() {
    let mut ft = FlowTable::new();
    let opts_plain = TcpOpts::default();
    let opts_sack = TcpOpts {
        has_sack: true,
        ..TcpOpts::default()
    };

    let _ = ft.process(
        &tcp_meta(1_000, 0, 1000, 5001, TCP_ACK, 4000, 64240),
        &opts_plain,
    );
    let _ = ft.process(
        &tcp_meta(2_000, 1, 5001, 2000, TCP_ACK, 0, 64240),
        &opts_plain,
    );

    // 1. DupAck #1 (same ack, same win)
    let o1 = ft.process(
        &tcp_meta(50_000, 1, 5001, 2000, TCP_ACK, 0, 64240),
        &opts_plain,
    );
    assert_eq!(o1.class, TcpPacketClass::DupAck);

    // 2. Window update (win changed, no SACK -> Normal, resets dup_ack_count)
    let o2 = ft.process(
        &tcp_meta(51_000, 1, 5001, 2000, TCP_ACK, 0, 65535),
        &opts_plain,
    );
    assert_eq!(o2.class, TcpPacketClass::Normal);

    // 3-4. Two DupAcks with SACK option even when win changes
    let o3 = ft.process(
        &tcp_meta(52_000, 1, 5001, 2000, TCP_ACK, 0, 64000),
        &opts_sack,
    );
    assert_eq!(o3.class, TcpPacketClass::DupAck);
    let o4 = ft.process(
        &tcp_meta(53_000, 1, 5001, 2000, TCP_ACK, 0, 64000),
        &opts_sack,
    );
    assert_eq!(o4.class, TcpPacketClass::DupAck);

    // 5a. Fast Retransmit (< 20ms after last DupAck, seq == 2000)
    let o5 = ft.process(
        &tcp_meta(54_000, 0, 2000, 5001, TCP_ACK, 1000, 64240),
        &opts_plain,
    );
    assert_eq!(o5.class, TcpPacketClass::FastRetransmit);
    assert_ne!(o5.derived_flags & derived_flags::FAST_RETX, 0);

    // 5b. Negative timing control (>= 20ms later) -> plain Retransmit
    let o6 = ft.process(
        &tcp_meta(80_000, 0, 2000, 5001, TCP_ACK, 1000, 64240),
        &opts_plain,
    );
    assert_eq!(o6.class, TcpPacketClass::Retransmit);
}

#[test]
fn d04_test6_spurious_retransmission_boundary_and_overlap() {
    let mut ft = FlowTable::new();
    let opts = TcpOpts::default();

    let _ = ft.process(&tcp_meta(1_000, 0, 1000, 5001, TCP_ACK, 3000, 64240), &opts);
    let _ = ft.process(&tcp_meta(2_000, 1, 5001, 4000, TCP_ACK, 0, 65535), &opts);

    // 1. Fully below last_ack
    let o1 = ft.process(
        &tcp_meta(250_000, 0, 2000, 5001, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_eq!(o1.class, TcpPacketClass::SpuriousRetransmit);

    // 2. Exact boundary (seq_end == last_ack)
    let o2 = ft.process(
        &tcp_meta(260_000, 0, 3000, 5001, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_eq!(o2.class, TcpPacketClass::SpuriousRetransmit);

    // 3. Overlapping past last_ack (3500..4500 > 4000) -> NOT spurious
    let o3 = ft.process(
        &tcp_meta(270_000, 0, 3500, 5001, TCP_ACK, 1000, 64240),
        &opts,
    );
    assert_ne!(o3.class, TcpPacketClass::SpuriousRetransmit);
    assert_eq!(o3.class, TcpPacketClass::Retransmit);
}

#[test]
fn d04_test7_wraparound_2gib_boundary_and_midstream_high_isn() {
    // RFC 1982 exact 2 GiB antisymmetry proof
    assert!(!seq_lt(0, 0x8000_0000));
    assert!(!seq_lt(0x8000_0000, 0));

    let mut ft = FlowTable::new();
    let opts = TcpOpts::default();

    // Mid-stream ISN >= 0x8000_0000 -> Normal, wraps to 0
    let o1 = ft.process(
        &tcp_meta(1_000, 0, 0xFFFF_FE00, 5001, TCP_ACK, 512, 64240),
        &opts,
    );
    assert_eq!(o1.class, TcpPacketClass::Normal);

    // Advances to 1000
    let o2 = ft.process(&tcp_meta(2_000, 0, 0, 5001, TCP_ACK, 1000, 64240), &opts);
    assert_eq!(o2.class, TcpPacketClass::Normal);

    // Retransmit across u32 wrap
    let o3 = ft.process(
        &tcp_meta(250_000, 0, 0xFFFF_FE00, 5001, TCP_ACK, 512, 64240),
        &opts,
    );
    assert_eq!(o3.class, TcpPacketClass::Retransmit);

    // Peer ACKs 1000, subsequent [0xFFFF_FF00..0x0000_0000) is SpuriousRetransmit
    let _ = ft.process(&tcp_meta(260_000, 1, 5001, 1000, TCP_ACK, 0, 65535), &opts);
    let o4 = ft.process(
        &tcp_meta(500_000, 0, 0xFFFF_FF00, 5001, TCP_ACK, 256, 64240),
        &opts,
    );
    assert_eq!(o4.class, TcpPacketClass::SpuriousRetransmit);

    // Packet >1 GiB behind max_seq_end (1000 - 0xA000_0000 > 1 GiB) -> DESYNC CAPTURE_GAP, not Retransmit
    let o5 = ft.process(
        &tcp_meta(600_000, 0, 0xA000_0000, 5001, TCP_ACK, 100, 64240),
        &opts,
    );
    assert_eq!(o5.class, TcpPacketClass::Normal);
    assert_ne!(o5.derived_flags & derived_flags::CAPTURE_GAP, 0);
}

#[test]
fn d04_test8_big_tcp_wire_len_padding_and_port_reuse() {
    let mut dns = None;
    let mut opts = TcpOpts::default();

    // BIG TCP frame: ip_tot_len = 0, wire_len = 196_662 -> payload_len = 196_662 - 14 - 20 - 20 = 196_608
    let mut big_frame = vec![0u8; 128];
    big_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    big_frame[14] = 0x45;
    big_frame[16..18].copy_from_slice(&0u16.to_be_bytes());
    big_frame[22] = 64;
    big_frame[23] = 6;
    big_frame[26..30].copy_from_slice(&[198, 51, 100, 10]);
    big_frame[30..34].copy_from_slice(&[192, 0, 2, 10]);
    big_frame[46] = 0x50;
    big_frame[47] = 0x10;
    let ParseOutcome::Parsed(m_big) = parse_packet_full(
        1_000,
        196_662,
        LinkType::Ethernet,
        &big_frame,
        &mut dns,
        &mut opts,
    ) else {
        panic!("expected BIG TCP Parsed");
    };
    assert_ne!(m_big.meta_flags & meta_flags::BIG_TCP, 0);
    assert_eq!(m_big.payload_len, 196_608);

    // Padded 60-byte frame with 40-byte IP packet -> payload_len == 0 (not 6)
    let mut pad_frame = vec![0u8; 60];
    pad_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pad_frame[14] = 0x45;
    pad_frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    pad_frame[22] = 64;
    pad_frame[23] = 6;
    pad_frame[46] = 0x50;
    pad_frame[47] = 0x10;
    let ParseOutcome::Parsed(m_pad) = parse_packet_full(
        2_000,
        60,
        LinkType::Ethernet,
        &pad_frame,
        &mut dns,
        &mut opts,
    ) else {
        panic!("expected padded ACK Parsed");
    };
    assert_eq!(m_pad.payload_len, 0);

    // 5-tuple port reuse after RST / idle
    let mut ft = FlowTable::new();
    let o1 = ft.process(
        &tcp_meta(100_000, 0, 0x1000_0000, 0, TCP_SYN, 0, 64240),
        &opts,
    );
    let _ = ft.process(
        &tcp_meta(
            110_000,
            1,
            0x2000_0000,
            0x1000_0001,
            TCP_SYN | TCP_ACK,
            0,
            65535,
        ),
        &opts,
    );
    let _ = ft.process(
        &tcp_meta(
            120_000,
            0,
            0x1000_0001,
            0x2000_0001,
            TCP_FIN | TCP_ACK,
            0,
            64240,
        ),
        &opts,
    );

    // 2s later, brand new SYN with ISN 0x9000_0000 resets incarnation & gets new flow_id
    let o2 = ft.process(
        &tcp_meta(2_120_000, 0, 0x9000_0000, 0, TCP_SYN, 0, 64240),
        &opts,
    );
    assert_eq!(o2.class, TcpPacketClass::Normal);
    assert_ne!(o2.flow_id, o1.flow_id);
}

#[test]
fn spoofed_syn_flood_respects_max_flows_and_counts_evictions() {
    let cap = 2_048usize;
    let mut ft = FlowTable::with_limits(cap, 0);
    let opts = TcpOpts::default();

    // Seed one established bidirectional flow that should survive Tier-1 SYN-only eviction
    let est = ft.process(&tcp_meta(1_000, 0, 1000, 0, TCP_SYN, 0, 64240), &opts);
    let _ = ft.process(
        &tcp_meta(2_000, 1, 5000, 1001, TCP_SYN | TCP_ACK, 0, 65535),
        &opts,
    );
    let _ = ft.process(&tcp_meta(3_000, 0, 1001, 5001, TCP_ACK, 0, 64240), &opts);

    for i in 0..100_000u32 {
        let mut m = tcp_meta(
            10_000 + u64::from(i),
            0,
            i.wrapping_mul(17),
            0,
            TCP_SYN,
            0,
            64240,
        );
        m.src_ip = 0xC633_0000u32.wrapping_add(i);
        m.src_port = 1024 + (i % 60_000) as u16;
        ft.process(&m, &opts);
        assert!(ft.active_flows() <= cap);
    }

    assert_eq!(ft.active_flows(), cap);
    assert_eq!(ft.evictions(), (100_000 + 1 - cap) as u64);
    assert!(ft.syn_evictions() > 0);
    assert!(
        ft.active_slot_by_id(est.flow_id).is_some(),
        "established flow should resist SYN-only eviction"
    );
}

proptest! {
    #[test]
    fn flow_table_never_panics_bounds_cap_and_monotonic_wrap_never_retx(
        steps in prop::collection::vec((any::<bool>(), any::<u16>(), 1u32..1400, 100u64..50_000), 1..250)
    ) {
        let mut ft = FlowTable::with_limits(32, 16);
        let opts = TcpOpts::default();
        let mut seq_dir0 = 0xFFFF_FFF0u32;
        let mut ts = 1_000u64;

        // First test strict wraparound monotonic advances never trigger Retransmit
        for &(_dir_b, _sport, plen, dt) in &steps {
            ts += dt;
            let out = ft.process(&tcp_meta(ts, 0, seq_dir0, 1, TCP_ACK, plen, 64240), &opts);
            prop_assert_ne!(out.class, TcpPacketClass::Retransmit);
            prop_assert_ne!(out.class, TcpPacketClass::FastRetransmit);
            prop_assert_ne!(out.class, TcpPacketClass::SpuriousRetransmit);
            seq_dir0 = seq_dir0.wrapping_add(plen);
            prop_assert!(ft.active_flows() <= 32);
        }

        // Direction normalization symmetry
        let a = tcp_meta(1, 0, 100, 200, TCP_ACK, 10, 64240);
        let b = tcp_meta(2, 1, 200, 110, TCP_ACK, 20, 64240);
        let out_a = ft.process(&a, &opts);
        let out_b = ft.process(&b, &opts);
        prop_assert_eq!(out_a.flow_id, out_b.flow_id);
        prop_assert_ne!(out_a.dir, out_b.dir);
    }
}
