use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use nc_engine::flow::FlowTable;
use nc_engine::store::codec::{decode_ts_u64, encode_ts_u64};
use nc_engine::store::{BlockBuilder, SegmentReader, SegmentWriter};
use nc_parse::{LinkType, PacketMeta, ParseOutcome, TcpOpts, parse_packet_full};
use nc_ring::{DEFAULT_SNAPLEN, PacketSlot};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

fn mk_mixed_frames(count: usize) -> Vec<Vec<u8>> {
    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let mut f = vec![0u8; 74];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        let proto = if i % 5 == 0 { 17 } else { 6 };
        let ip_len: u16 = if proto == 6 { 60 } else { 40 };
        f[16..18].copy_from_slice(&ip_len.to_be_bytes());
        f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&[198, 51, 100, (1 + (i % 200)) as u8]);
        f[30..34].copy_from_slice(&[192, 0, 2, 10]);
        let sport = 20000 + (i % 1000) as u16;
        let dport: u16 = if proto == 6 { 443 } else { 53 };
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        if proto == 6 {
            let seq = 1000u32 + (i as u32) * 20;
            f[38..42].copy_from_slice(&seq.to_be_bytes());
            f[42..46].copy_from_slice(&1u32.to_be_bytes());
            f[46] = 0x50;
            f[47] = if i % 10 == 0 { 0x02 } else { 0x18 };
            f[48..50].copy_from_slice(&64240u16.to_be_bytes());
        } else {
            f[38..40].copy_from_slice(&20u16.to_be_bytes());
        }
        frames.push(f);
    }
    frames
}

fn bench_parse_10k_mixed(c: &mut Criterion) {
    let frames = mk_mixed_frames(10_000);
    let mut group = c.benchmark_group("nc_parse");
    group.throughput(Throughput::Elements(10_000));
    group.bench_function("parse_10k_mixed", |b| {
        b.iter(|| {
            let mut ok_count = 0u64;
            let mut dns_out = None;
            let mut opts = TcpOpts::default();
            for (idx, f) in frames.iter().enumerate() {
                if let ParseOutcome::Parsed(m) = parse_packet_full(
                    1_766_534_400_000_000 + idx as u64 * 10,
                    f.len() as u32,
                    LinkType::Ethernet,
                    black_box(f.as_slice()),
                    &mut dns_out,
                    &mut opts,
                ) {
                    ok_count += m.wire_len as u64;
                }
            }
            black_box(ok_count)
        });
    });
    group.finish();
}

fn bench_flow_table_4k(c: &mut Criterion) {
    let frames = mk_mixed_frames(4_096);
    let mut metas = Vec::with_capacity(4_096);
    let mut dns_out = None;
    let mut opts = TcpOpts::default();
    for (idx, f) in frames.iter().enumerate() {
        if let ParseOutcome::Parsed(m) = parse_packet_full(
            1_766_534_400_000_000 + idx as u64 * 100,
            f.len() as u32,
            LinkType::Ethernet,
            f,
            &mut dns_out,
            &mut opts,
        ) {
            metas.push(m);
        }
    }

    let mut group = c.benchmark_group("nc_flow");
    group.throughput(Throughput::Elements(metas.len() as u64));
    group.bench_function("flow_update_4k_mixed", |b| {
        let mut ft = FlowTable::new();
        let opts = TcpOpts::default();
        // Warm flows once so steady-state updates measure hot lookup+state transition.
        for m in &metas {
            let _ = ft.process(m, &opts);
        }
        b.iter(|| {
            let mut retx_acc = 0u64;
            for m in &metas {
                let out = ft.process(black_box(m), &opts);
                retx_acc += u64::from(out.derived_flags);
            }
            black_box(retx_acc)
        });
    });
    group.finish();
}

fn bench_ts_dod_65k(c: &mut Criterion) {
    let ts: Vec<u64> = (0..65_536u64)
        .map(|i| 1_766_534_400_000_000 + i * 17 + (i % 7) * 3)
        .collect();
    let mut buf = Vec::with_capacity(262_144);

    let mut group = c.benchmark_group("nc_codec");
    group.throughput(Throughput::Elements(ts.len() as u64));
    group.bench_function("ts_dod_encode_decode_65k", |b| {
        b.iter(|| {
            let enc = encode_ts_u64(black_box(&ts), &mut buf);
            let dec = decode_ts_u64(black_box(&buf), ts.len(), enc).expect("decode ts");
            black_box(dec.len())
        });
    });
    group.finish();
}

fn bench_spsc_nc_ring_vs_rtrb(c: &mut Criterion) {
    const N: u64 = 65_536;
    let mut group = c.benchmark_group("spsc_2thread_65k_slots");
    group.throughput(Throughput::Elements(N));

    group.bench_function("nc_ring_cached_4096", |b| {
        b.iter(|| {
            let (mut prod, mut cons) = nc_ring::channel::<PacketSlot>(4096);
            let done = Arc::new(AtomicBool::new(false));
            let done_c = Arc::clone(&done);
            let cons_h = thread::spawn(move || {
                let mut sum = 0u64;
                loop {
                    let got = cons.drain_batch(64, |s| {
                        sum = sum.wrapping_add(s.ts_us);
                    });
                    if got == 0 && done_c.load(Ordering::Acquire) {
                        while cons.drain_batch(64, |s| sum = sum.wrapping_add(s.ts_us)) > 0 {}
                        break;
                    }
                    if got == 0 {
                        std::hint::spin_loop();
                    }
                }
                sum
            });

            for i in 0..N {
                loop {
                    let res = prod.try_write_with(|slot| {
                        slot.write(PacketSlot {
                            ts_us: i,
                            wire_len: 64,
                            cap_len: 64,
                            link_type: 1,
                            data: [0u8; DEFAULT_SNAPLEN],
                        });
                    });
                    if res.is_ok() {
                        break;
                    }
                    std::hint::spin_loop();
                }
            }
            done.store(true, Ordering::Release);
            black_box(cons_h.join().unwrap())
        });
    });

    group.bench_function("rtrb_0_4_1_baseline_4096", |b| {
        b.iter(|| {
            let (mut prod, mut cons) = rtrb::RingBuffer::<PacketSlot>::new(4096);
            let done = Arc::new(AtomicBool::new(false));
            let done_c = Arc::clone(&done);
            let cons_h = thread::spawn(move || {
                let mut sum = 0u64;
                loop {
                    if let Ok(slot) = cons.pop() {
                        sum = sum.wrapping_add(slot.ts_us);
                    } else if done_c.load(Ordering::Acquire) {
                        while let Ok(slot) = cons.pop() {
                            sum = sum.wrapping_add(slot.ts_us);
                        }
                        break;
                    } else {
                        std::hint::spin_loop();
                    }
                }
                sum
            });

            for i in 0..N {
                let slot = PacketSlot {
                    ts_us: i,
                    wire_len: 64,
                    cap_len: 64,
                    link_type: 1,
                    data: [0u8; DEFAULT_SNAPLEN],
                };
                let mut cur = slot;
                loop {
                    match prod.push(cur) {
                        Ok(()) => break,
                        Err(rtrb::PushError::Full(returned)) => {
                            cur = returned;
                            std::hint::spin_loop();
                        }
                    }
                }
            }
            done.store(true, Ordering::Release);
            black_box(cons_h.join().unwrap())
        });
    });
    group.finish();
}

fn bench_block_encode_decode_65k(c: &mut Criterion) {
    let metas: Vec<PacketMeta> = (0..65_536u32)
        .map(|i| PacketMeta {
            ts_us: 1_766_534_400_000_000 + u64::from(i) * 15,
            wire_len: 64 + (i % 1400),
            payload_len: (i % 1400),
            src_ip: 0xC633_6401 + (i % 32),
            dst_ip: 0xC000_020A,
            seq: 1000 + i * 24,
            ack: 1,
            cap_len: 64,
            src_port: 30000 + (i % 64) as u16,
            dst_port: 443,
            window: 64_240,
            vlan_id: 0,
            proto: 6,
            tcp_flags: 0x18,
            ttl: 64,
            meta_flags: 0,
            dns_rcode: 0,
            ip_flags: 0x02,
        })
        .collect();

    let path = std::env::temp_dir().join(format!("nc_bench_blk_{}.nchr", std::process::id()));
    let mut group = c.benchmark_group("nc_store");
    group.throughput(Throughput::Elements(metas.len() as u64));

    group.bench_function("block_encode_write_seal_65k", |b| {
        let mut builder = BlockBuilder::new();
        b.iter(|| {
            let mut w = SegmentWriter::create(&path).expect("create");
            for (i, m) in metas.iter().enumerate() {
                builder.push(m, (i % 64) as u32 + 1, 0);
            }
            w.flush_block(&mut builder).expect("flush");
            let idx = w.seal().expect("seal");
            black_box(idx.len())
        });
    });

    // Pre-write once for clean decode timing
    {
        let mut w = SegmentWriter::create(&path).expect("create");
        let mut builder = BlockBuilder::new();
        for (i, m) in metas.iter().enumerate() {
            builder.push(m, (i % 64) as u32 + 1, 0);
        }
        w.flush_block(&mut builder).expect("flush");
        w.seal().expect("seal");
    }
    let reader = SegmentReader::open(&path).expect("open");
    let blk_entry = reader.blocks()[0];

    group.bench_function("block_read_decode_65k", |b| {
        b.iter(|| {
            reader.clear_cache();
            let blk = reader
                .read_block(black_box(&blk_entry))
                .expect("read_block");
            black_box(blk.packet_count)
        });
    });

    let _ = std::fs::remove_file(&path);
    group.finish();
}

criterion_group!(
    name = benches;
    config = Criterion::default()
        .warm_up_time(Duration::from_secs(5))
        .measurement_time(Duration::from_secs(10));
    targets =
        bench_parse_10k_mixed,
        bench_flow_table_4k,
        bench_ts_dod_65k,
        bench_spsc_nc_ring_vs_rtrb,
        bench_block_encode_decode_65k
);
criterion_main!(benches);
