#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_engine::rollup::decode_nagg_bytes;

fuzz_target!(|data: &[u8]| {
    let _ = decode_nagg_bytes(data);
});

