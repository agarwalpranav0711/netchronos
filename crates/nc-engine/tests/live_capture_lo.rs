//! Loopback live-capture integration test (`--features live-capture`, requires CAP_NET_RAW or root).

#[cfg(feature = "live-capture")]
#[test]
#[ignore = "requires CAP_NET_RAW / root privileges on loopback interface `lo`"]
fn live_capture_loopback_ingests_tcp_packets() {
    use nc_engine::live_capture::{LiveConfig, spawn_live_pipeline};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let dir = std::env::temp_dir().join(format!("nc_live_lo_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store_path = dir.join("live.nchr");
    let stop = Arc::new(AtomicBool::new(false));
    let mut handle =
        spawn_live_pipeline(LiveConfig::new("lo".into(), store_path, Arc::clone(&stop)))
            .expect("spawn_live_pipeline on lo");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        for _ in 0..5 {
            if let Ok((_s, _)) = listener.accept() {}
        }
    });
    for _ in 0..5 {
        let _ = TcpStream::connect(addr);
        thread::sleep(Duration::from_millis(20));
    }
    let _ = srv.join();
    thread::sleep(Duration::from_millis(120));
    stop.store(true, Ordering::Release);
    let snap = handle.wait().unwrap();
    assert!(snap.counters.parsed_ok > 0, "expected loopback packets");
    let _ = std::fs::remove_dir_all(&dir);
}
