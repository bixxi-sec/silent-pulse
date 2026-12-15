//! Silent-Pulse Phase 3/4 CLI: Live Loopback Adaptive Covert Channel & Telemetry Exporter.
//!
//! Reads a Network DNA JSON exported by `core-cpp` (`sp_recon --export-dna`),
//! performs an ephemeral X25519 handshake on `127.0.0.1`, and transmits
//! DNA-mimicking ChaCha20-Poly1305 frames over local loopback UDP.

use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::thread;

use sp_channel::dna::NetworkDna;
use sp_channel::mimic::AdaptiveMimic;
use sp_channel::transport::CovertPeer;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut dna_path: Option<String> = None;
    let mut telemetry_path: Option<String> = None;
    let mut count: usize = 5;
    let mut apply_delay = true;
    let mut quiet = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dna" if i + 1 < args.len() => {
                dna_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--export-telemetry" if i + 1 < args.len() => {
                telemetry_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--count" if i + 1 < args.len() => {
                count = args[i + 1].parse().unwrap_or(5);
                i += 2;
            }
            "--no-sleep" => {
                apply_delay = false;
                i += 1;
            }
            "--quiet" => {
                quiet = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let dna_path = match dna_path {
        Some(p) => p,
        None => {
            eprintln!("Usage: sp-channel --dna <dna.json> [--count <N>] [--no-sleep] [--quiet] [--export-telemetry <out.csv>]");
            std::process::exit(1);
        }
    };

    let dna = NetworkDna::from_file(Path::new(&dna_path)).unwrap_or_else(|e| {
        eprintln!("Failed to load Network DNA from '{dna_path}': {e:?}");
        std::process::exit(1);
    });

    println!("=== Silent-Pulse Adaptive Channel (Loopback Lab) ===");
    println!(
        "Loaded C++ Network DNA v{} (observed sizes: {:.0}..{:.0}B, mean IAT: {:.1} ms)",
        dna.schema_version,
        dna.packet_size_bytes.min,
        dna.packet_size_bytes.max,
        dna.inter_arrival_us.mean / 1000.0
    );

    let server_sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback responder");
    let server_addr = server_sock.local_addr().unwrap();
    let server_mimic = AdaptiveMimic::new(dna.clone());

    let responder = thread::spawn(move || {
        let mut peer = CovertPeer::accept_loopback(server_sock, server_mimic)
            .expect("responder handshake");
        for _ in 0..count {
            let (msg, wire_len) = peer.recv_mimicked().expect("responder recv");
            if !quiet {
                let text = String::from_utf8_lossy(&msg);
                println!("  [Responder] Decrypted {wire_len:>4}B frame -> \"{text}\"");
            }
        }
        peer.send_mimicked(b"SESSION_OK", false)
            .expect("responder ack");
    });

    let mut initiator =
        CovertPeer::connect_loopback(server_addr, AdaptiveMimic::new(dna))
            .expect("initiator handshake");
    println!("[Handshake] Ephemeral X25519 + Forward Secrecy Ratchet established on {server_addr}");

    let mut csv_rows = Vec::with_capacity(count);
    for seq in 0..count {
        let payload = format!("silent-pulse-telemetry-msg-#{seq}");
        let m = initiator
            .send_mimicked(payload.as_bytes(), apply_delay)
            .expect("initiator send");
        if !quiet {
            println!(
                "  [Initiator] Sent msg #{seq} ({:>2}B plain -> {:>4}B shaped, delay={:>5}us, H={:.2} bits/B)",
                m.plaintext_len, m.wire_frame_len, m.delay_us, m.shannon_entropy
            );
        }
        csv_rows.push(format!("{seq},{},{},{:.4}", m.wire_frame_len, m.delay_us, m.shannon_entropy));
    }

    let (ack, ack_wire) = initiator.recv_mimicked().expect("initiator recv ack");
    println!(
        "[Complete] Transferred {count} encrypted shaped frames; responder ACK ({ack_wire}B): \"{}\"",
        String::from_utf8_lossy(&ack)
    );
    responder.join().unwrap();

    if let Some(out_csv) = telemetry_path {
        if let Some(parent) = Path::new(&out_csv).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let mut f = File::create(&out_csv).expect("create telemetry csv");
        writeln!(f, "seq,packet_size_bytes,inter_arrival_us,shannon_entropy").unwrap();
        for row in csv_rows {
            writeln!(f, "{row}").unwrap();
        }
        println!("[Telemetry] Exported {count} covert traffic records to: {out_csv}");
    }
}
