#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_engine::filter::FilterAst;
use nc_engine::flow::{FlowSummary, NormalizedFlowKey};
use nc_parse::PacketMeta;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(ast) = FilterAst::parse(raw) {
            let meta = PacketMeta::default();
            let _ = ast.matches_row(&meta, 1, 0);
            let flow = FlowSummary {
                flow_id: 1,
                key: NormalizedFlowKey {
                    addr_lo: 0xC633_6401,
                    addr_hi: 0xCB00_7102,
                    port_lo: 50000,
                    port_hi: 443,
                    proto: 6,
                },
                first_ts_us: 0,
                last_ts_us: 1000,
                syn_ts_us: None,
                synack_ts_us: None,
                synack_seq: 0,
                packets: [1, 1],
                bytes: [100, 100],
                retx_packets: [0, 0],
                retx_bytes: [0, 0],
                ooo_packets: [0, 0],
                dup_acks: [0, 0],
                rsts: 0,
                seen_dirs: 3,
                saw_fin: false,
                handshake_completed: false,
                capture_gap: false,
                handshake_retx: false,
                irtt_us: None,
                syn_to_synack_us: None,
                synack_to_ack_us: None,
                srtt_us: None,
                rttvar_us: 0.0,
                rtt_max_us: 0,
            };
            let _ = ast.matches_flow(&flow);
        }
    }
});

