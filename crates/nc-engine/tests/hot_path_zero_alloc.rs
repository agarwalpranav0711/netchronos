//! Feature-gated `dhat` zero-allocation proof for steady-state packet hot paths (`cargo test -p nc-engine --features dhat-heap --test hot_path_zero_alloc`).

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[cfg(feature = "dhat-heap")]
fn mk_tcp_frame(sport: u16, seq: u32) -> [u8; 64] {
    let mut f = [0u8; 64];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&50u16.to_be_bytes());
    f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    f[22] = 64;
    f[23] = 6;
    f[26..30].copy_from_slice(&[198, 51, 100, 10]);
    f[30..34].copy_from_slice(&[192, 0, 2, 20]);
    f[34..36].copy_from_slice(&sport.to_be_bytes());
    f[36..38].copy_from_slice(&443u16.to_be_bytes());
    f[38..42].copy_from_slice(&seq.to_be_bytes());
    f[42..46].copy_from_slice(&1u32.to_be_bytes());
    f[46] = 0x50;
    f[47] = 0x18;
    f[48..50].copy_from_slice(&64_240u16.to_be_bytes());
    f
}

#[cfg(feature = "dhat-heap")]
#[test]
fn hot_path_dhat_zero_allocations_after_warmup() {
    use nc_engine::detect::{DetectEngine, DetectorConfig};
    use nc_engine::flow::FlowTable;
    use nc_parse::{LinkType, ParseOutcome, TcpOpts, parse_packet_full};
    use nc_ring::{DEFAULT_SNAPLEN, PacketSlot, channel};

    let _profiler = dhat::Profiler::builder().testing().build();

    let (mut prod, mut cons) = channel::<PacketSlot>(1024);
    let mut ft = FlowTable::new();
    let mut det = DetectEngine::new(DetectorConfig::default());
    let base_ts = 1_766_534_400_000_000u64;

    // Warm up 16 active flows inside the first active second.
    for i in 0..32u32 {
        let frame = mk_tcp_frame(40_000 + (i % 16) as u16, 1_000 + i * 10);
        let mut dns_out = None;
        let mut opts = TcpOpts::default();
        if let ParseOutcome::Parsed(meta) = parse_packet_full(
            base_ts + u64::from(i) * 10,
            64,
            LinkType::Ethernet,
            &frame,
            &mut dns_out,
            &mut opts,
        ) {
            let flow = ft.process(&meta, &opts);
            det.push_packet(&meta, &flow);
        }
    }

    let before = dhat::HeapStats::get();

    for i in 0..10_000u32 {
        let sport = 40_000 + (i % 16) as u16;
        let seq = 2_000 + i * 10;
        let frame = mk_tcp_frame(sport, seq);
        prod.try_write_with(|slot| {
            let s = slot.write(PacketSlot {
                ts_us: base_ts + 500 + u64::from(i) * 10,
                wire_len: 64,
                cap_len: 64,
                link_type: 1,
                data: [0u8; DEFAULT_SNAPLEN],
            });
            s.data[..64].copy_from_slice(&frame);
        })
        .expect("ring push");

        let slot = cons.try_pop().expect("ring pop");
        let mut dns_out = None;
        let mut opts = TcpOpts::default();
        if let ParseOutcome::Parsed(meta) = parse_packet_full(
            slot.ts_us,
            slot.wire_len,
            LinkType::Ethernet,
            &slot.data[..slot.cap_len as usize],
            &mut dns_out,
            &mut opts,
        ) {
            let flow = ft.process(&meta, &opts);
            det.push_packet(&meta, &flow);
        }
    }

    let after = dhat::HeapStats::get();
    let delta_blocks = after.total_blocks.saturating_sub(before.total_blocks);
    let delta_bytes = after.total_bytes.saturating_sub(before.total_bytes);
    println!("dhat_hot_path_10k_pkts: delta_blocks={delta_blocks} delta_bytes={delta_bytes}");
    assert_eq!(
        delta_blocks, 0,
        "expected 0 heap allocations per packet after warmup"
    );
}
