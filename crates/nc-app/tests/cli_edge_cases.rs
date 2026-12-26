//! Bug-bash CLI & server edge-case regression tests (`Checkpoint N`).

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_netchronos"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn cli_help_and_version_exit_zero_cleanly() {
    for flag in ["--help", "-h", "--version", "-V"] {
        let out = Command::new(bin_path()).arg(flag).output().unwrap();
        assert!(out.status.success(), "flag {flag} failed: {:?}", out);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("netchronos"));
    }
    let sub_help = Command::new(bin_path())
        .args(["replay", "--help"])
        .output()
        .unwrap();
    assert!(sub_help.status.success());
}

#[test]
fn cli_bad_inputs_never_panic_and_exit_nonzero() {
    let dir = std::env::temp_dir().join(format!("nc_cli_bugbash_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Missing file
    for args in [
        vec!["replay", "/nonexistent_nc_xyz/missing.pcap"],
        vec!["serve", "--pcap", "/nonexistent_nc_xyz/missing.pcap"],
        vec!["bench-ingest", "/nonexistent_nc_xyz/missing.pcap"],
        vec!["badcmd"],
    ] {
        let out = Command::new(bin_path()).args(&args).output().unwrap();
        assert!(!out.status.success(), "expected failure for {args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !err.contains("panicked"),
            "panic output for {args:?}: {err}"
        );
    }

    // 2. Directory passed where pcap expected
    let out_dir = Command::new(bin_path())
        .args(["replay", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_dir.status.success());
    let err_dir = String::from_utf8_lossy(&out_dir.stderr);
    assert!(
        err_dir.contains("directory") || err_dir.contains("failed"),
        "unexpected dir error: {err_dir}"
    );

    // 3. 0-byte file
    let zero_p = dir.join("empty.pcap");
    std::fs::write(&zero_p, b"").unwrap();
    let out_zero = Command::new(bin_path())
        .args(["replay", zero_p.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_zero.status.success());
    let err_zero = String::from_utf8_lossy(&out_zero.stderr);
    assert!(!err_zero.contains("panicked"));

    // 4. Valid 24-byte 0-packet pcap -> exits 0 with parsed=0
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    hdr.extend_from_slice(&2u16.to_le_bytes());
    hdr.extend_from_slice(&4u16.to_le_bytes());
    hdr.extend_from_slice(&0i32.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&240u32.to_le_bytes());
    hdr.extend_from_slice(&1u32.to_le_bytes());
    let empty_valid = dir.join("zero_pkts.pcap");
    std::fs::write(&empty_valid, &hdr).unwrap();
    let out_ok = Command::new(bin_path())
        .args(["replay", empty_valid.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_ok.status.success());
    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    assert!(stdout_ok.contains("packets_read:  0"));

    // 5. ARP-only pcap -> exits 0, ignored=1, parsed=0
    let mut arp = hdr;
    let mut frame = [0u8; 42];
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
    arp.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    arp.extend_from_slice(&0u32.to_le_bytes());
    arp.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    arp.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    arp.extend_from_slice(&frame);
    let arp_p = dir.join("arp_only.pcap");
    std::fs::write(&arp_p, &arp).unwrap();
    let out_arp = Command::new(bin_path())
        .args(["replay", arp_p.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_arp.status.success());
    let stdout_arp = String::from_utf8_lossy(&out_arp.stdout);
    assert!(stdout_arp.contains("parsed:        0"));
    assert!(stdout_arp.contains("ignored:      1"));

    // 6. Explicit --port already bound -> crisp bind error (no panic)
    let blocker = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = blocker.local_addr().unwrap().port().to_string();
    let sample = repo_root().join("testdata/synth_mixed.pcap");
    let out_busy = Command::new(bin_path())
        .args([
            "serve",
            "--pcap",
            sample.to_str().unwrap(),
            "--port",
            &busy_port,
        ])
        .output()
        .unwrap();
    assert!(!out_busy.status.success());
    let err_busy = String::from_utf8_lossy(&out_busy.stderr);
    assert!(
        err_busy.contains("failed binding"),
        "expected bind failure msg, got: {err_busy}"
    );
    assert!(!err_busy.contains("panicked"));
    drop(blocker);

    let _ = std::fs::remove_dir_all(&dir);
}
