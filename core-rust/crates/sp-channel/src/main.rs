//! Silent-Pulse adaptive covert channel CLI.
//!
//! Modes:
//! - `--mode listen --bind 0.0.0.0:4443 --dna <dna.json> [--out-dir received]`
//!     Listens for a signatureless X25519 peer, decrypts live text messages and
//!     SHA-256 verified fragmented files, and silently drops chaff cover traffic.
//! - `--mode send --target <ip:port> --dna <dna.json> [--msg <text> | --file <path>]`
//!     Connects to a listening peer; sends a single message, a fragmented file,
//!     or opens an interactive live encrypted session (`/chaff`, `/quit`).
//! - `--mode demo --dna <dna.json> [--count N] [--no-sleep] [--quiet] [--export-telemetry out.csv]`
//!     Runs a self-contained loopback benchmark transfer (default when `--mode` is omitted).

use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::thread;
use std::time::Duration;

use sp_channel::dna::NetworkDna;
use sp_channel::mimic::AdaptiveMimic;
use sp_channel::transport::{CovertPeer, Encapsulation};
use sp_crypto::hkdf::sha256;

const PREFIX_TEXT: &[u8] = b"TEXT|";
const PREFIX_FILE: &[u8] = b"FILE|";
const PREFIX_ROTATE: &[u8] = b"ROTATE";
const PREFIX_QUIT: &[u8] = b"QUIT";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn print_usage() {
    eprintln!(
        "Silent-Pulse Adaptive Channel CLI\n\
         \n\
         Usage:\n\
           sp-channel --mode listen --bind <ip:port> --dna <dna.json> [--encap raw|tls] [--out-dir <dir>]\n\
           sp-channel --mode send   --target <ip:port> --dna <dna.json> [--encap raw|tls] [--rotate-every <N>] [--msg <text> | --file <path>] [--no-sleep]\n\
           sp-channel --mode demo   --dna <dna.json> [--count <N>] [--no-sleep] [--quiet] [--export-telemetry <csv>]"
    );
}

fn run_listen(bind_addr: &str, dna: NetworkDna, encap: Encapsulation, out_dir: &str) {
    println!("=== Silent-Pulse Listener ===");
    println!(
        "Loaded Network DNA v{} (sizes: {:.0}..{:.0}B, mean IAT: {:.1} ms, encap: {:?})",
        dna.schema_version,
        dna.packet_size_bytes.min,
        dna.packet_size_bytes.max,
        dna.inter_arrival_us.mean / 1000.0,
        encap
    );

    let mut sock = UdpSocket::bind(bind_addr).unwrap_or_else(|e| {
        eprintln!("Failed to bind UDP socket on '{bind_addr}': {e}");
        std::process::exit(1);
    });

    loop {
        println!("[Listening] Waiting for signatureless X25519 handshake on {bind_addr}...");
        let mut peer = CovertPeer::accept_socket_with_encap(
            sock,
            AdaptiveMimic::new(dna.clone()),
            encap,
            None,
        )
        .unwrap_or_else(|e| {
            eprintln!("Handshake failed: {e:?}");
            std::process::exit(1);
        });
        println!(
            "[Connected] Forward-Secrecy session established with {}",
            peer.peer_addr()
        );

        let mut rotated = false;
        loop {
            let (payload, last_wire_len) = match peer.recv_mimicked() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[Session] Receive error or closed: {e:?}");
                    break;
                }
            };

            if payload == PREFIX_ROTATE {
                println!("[Session] Peer initiated ephemeral flow rotation (rekeying on fresh port)...");
                let _ = peer.send_mimicked(b"ROTATE_OK", false);
                rotated = true;
                break;
            }

            if payload == PREFIX_QUIT {
                println!("[Session] Peer requested graceful disconnect.");
                let _ = peer.send_mimicked(b"BYE", false);
                break;
            }

            if let Some(rest) = payload.strip_prefix(PREFIX_TEXT) {
                let text = String::from_utf8_lossy(rest);
                println!("  [Peer | {last_wire_len:>4}B shaped] {text}");
                let _ = peer.send_mimicked(b"ACK", false);
            } else if let Some(rest) = payload.strip_prefix(PREFIX_FILE) {
                let mut parts = rest.splitn(3, |&b| b == b'|');
                let raw_name = parts.next().unwrap_or(b"received.bin");
                let expected_hash = parts.next().unwrap_or(b"");
                let file_bytes = parts.next().unwrap_or(b"");

                let raw_name_str = String::from_utf8_lossy(raw_name);
                let safe_name = Path::new(raw_name_str.as_ref())
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("received.bin");
                let actual_hash = to_hex(&sha256(file_bytes));
                let expected_str = String::from_utf8_lossy(expected_hash);

                let _ = fs::create_dir_all(out_dir);
                let save_path = Path::new(out_dir).join(safe_name);
                match fs::write(&save_path, file_bytes) {
                    Ok(_) if actual_hash == expected_str => {
                        println!(
                            "  [File Received] Saved '{}' ({} bytes, SHA-256 VERIFIED: {}...)",
                            save_path.display(),
                            file_bytes.len(),
                            &actual_hash[..16]
                        );
                        let _ = peer.send_mimicked(b"FILE_OK", false);
                    }
                    Ok(_) => {
                        eprintln!(
                            "  [File Warning] Saved '{}' but SHA-256 mismatch!",
                            save_path.display()
                        );
                        let _ = peer.send_mimicked(b"FILE_HASH_ERR", false);
                    }
                    Err(e) => {
                        eprintln!("  [File Error] Could not save '{}': {e}", save_path.display());
                        let _ = peer.send_mimicked(b"FILE_IO_ERR", false);
                    }
                }
            } else {
                println!(
                    "  [Peer | {last_wire_len:>4}B shaped] {}",
                    String::from_utf8_lossy(&payload)
                );
                let _ = peer.send_mimicked(b"ACK", false);
            }
        }

        if rotated {
            sock = peer.into_socket();
            continue;
        }
        break;
    }
}

fn run_send(
    target_str: &str,
    dna: NetworkDna,
    encap: Encapsulation,
    rotate_every: usize,
    single_msg: Option<String>,
    file_path: Option<String>,
    apply_delay: bool,
) {
    let target_addr: SocketAddr = target_str.parse().unwrap_or_else(|e| {
        eprintln!("Invalid target address '{target_str}' (expected ip:port): {e}");
        std::process::exit(1);
    });

    println!("=== Silent-Pulse Sender ===");
    println!(
        "Loaded Network DNA v{} (sizes: {:.0}..{:.0}B, mean IAT: {:.1} ms, encap: {:?})",
        dna.schema_version,
        dna.packet_size_bytes.min,
        dna.packet_size_bytes.max,
        dna.inter_arrival_us.mean / 1000.0,
        encap
    );

    let mut peer = CovertPeer::connect_with_encap(
        "0.0.0.0:0",
        target_addr,
        AdaptiveMimic::new(dna.clone()),
        encap,
        Some(Duration::from_secs(10)),
    )
    .unwrap_or_else(|e| {
        eprintln!("Failed to establish session with {target_addr}: {e:?}");
        std::process::exit(1);
    });
    println!(
        "[Connected] Signatureless X25519 + Forward-Secrecy session established with {} (local port {})",
        target_addr,
        peer.local_addr().map(|a| a.port()).unwrap_or(0)
    );

    // One-shot file transfer mode
    if let Some(path) = file_path {
        let data = fs::read(&path).unwrap_or_else(|e| {
            eprintln!("Failed to read file '{path}': {e}");
            std::process::exit(1);
        });
        let fname = Path::new(&path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("payload.bin");
        let digest = to_hex(&sha256(&data));

        let mut blob = Vec::with_capacity(PREFIX_FILE.len() + fname.len() + 1 + digest.len() + 1 + data.len());
        blob.extend_from_slice(PREFIX_FILE);
        blob.extend_from_slice(fname.as_bytes());
        blob.push(b'|');
        blob.extend_from_slice(digest.as_bytes());
        blob.push(b'|');
        blob.extend_from_slice(&data);

        // Fragment into 120-byte chunks so every outer packet fits comfortably inside typical DNA bins
        let metrics = peer
            .send_fragmented(&blob, 120, apply_delay)
            .expect("send fragmented file");
        let total_wire: usize = metrics.iter().map(|m| m.wire_frame_len).sum();
        let avg_h: f64 = metrics.iter().map(|m| m.shannon_entropy).sum::<f64>() / (metrics.len() as f64);
        println!(
            "[Sent File] '{}' ({}B plain -> {} fragments, {}B shaped on wire, avg H={:.2} bits/B)",
            fname,
            data.len(),
            metrics.len(),
            total_wire,
            avg_h
        );

        let (ack, _) = peer.recv_mimicked().expect("receive file ack");
        println!("[Peer ACK] {}", String::from_utf8_lossy(&ack));
        let _ = peer.send_mimicked(PREFIX_QUIT, false);
        let _ = peer.recv_mimicked();
        return;
    }

    // One-shot single message mode
    if let Some(msg) = single_msg {
        let mut framed = Vec::with_capacity(PREFIX_TEXT.len() + msg.len());
        framed.extend_from_slice(PREFIX_TEXT);
        framed.extend_from_slice(msg.as_bytes());

        let m = peer.send_mimicked(&framed, apply_delay).expect("send message");
        println!(
            "[Sent] {}B plain -> {}B shaped (delay={}us, H={:.2} bits/B)",
            msg.len(),
            m.wire_frame_len,
            m.delay_us,
            m.shannon_entropy
        );
        let (ack, _) = peer.recv_mimicked().expect("receive ack");
        println!("[Peer ACK] {}", String::from_utf8_lossy(&ack));
        let _ = peer.send_mimicked(PREFIX_QUIT, false);
        let _ = peer.recv_mimicked();
        return;
    }

    // Interactive live session mode
    println!("Interactive mode ready. Type a message and press Enter.");
    println!("Commands: '/chaff' (cover traffic), '/rotate' (new ephemeral port + X25519 rekey), '/quit' (disconnect)\n");

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut sent_in_flow: usize = 0;

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "/quit" {
            let _ = peer.send_mimicked(PREFIX_QUIT, false);
            let _ = peer.recv_mimicked();
            println!("[Disconnected]");
            break;
        }
        if trimmed == "/rotate" {
            let _ = peer.send_mimicked(PREFIX_ROTATE, false);
            let _ = peer.recv_mimicked();
            drop(peer);
            peer = CovertPeer::connect_with_encap(
                "0.0.0.0:0",
                target_addr,
                AdaptiveMimic::new(dna.clone()),
                encap,
                Some(Duration::from_secs(10)),
            )
            .expect("rotated handshake");
            sent_in_flow = 0;
            println!(
                "  [Rotated] Fresh ephemeral X25519 session established (new local port {})",
                peer.local_addr().map(|a| a.port()).unwrap_or(0)
            );
            let _ = stdout.flush();
            continue;
        }
        if trimmed == "/chaff" {
            let m = peer.send_chaff(apply_delay).expect("send chaff");
            println!(
                "  [Chaff Sent] 0B plain -> {}B shaped decoy (delay={}us, H={:.2} bits/B)",
                m.wire_frame_len, m.delay_us, m.shannon_entropy
            );
            let _ = stdout.flush();
            continue;
        }

        let mut framed = Vec::with_capacity(PREFIX_TEXT.len() + trimmed.len());
        framed.extend_from_slice(PREFIX_TEXT);
        framed.extend_from_slice(trimmed.as_bytes());

        let m = peer.send_mimicked(&framed, apply_delay).expect("send text");
        let (ack, _) = peer.recv_mimicked().expect("recv ack");
        sent_in_flow += 1;
        println!(
            "  [Sent] {}B -> {}B shaped (delay={}us, H={:.2} bits/B) | Peer: {}",
            trimmed.len(),
            m.wire_frame_len,
            m.delay_us,
            m.shannon_entropy,
            String::from_utf8_lossy(&ack)
        );

        if rotate_every > 0 && sent_in_flow >= rotate_every {
            let _ = peer.send_mimicked(PREFIX_ROTATE, false);
            let _ = peer.recv_mimicked();
            drop(peer);
            peer = CovertPeer::connect_with_encap(
                "0.0.0.0:0",
                target_addr,
                AdaptiveMimic::new(dna.clone()),
                encap,
                Some(Duration::from_secs(10)),
            )
            .expect("auto-rotated handshake");
            sent_in_flow = 0;
            println!(
                "  [Auto-Rotated] New short-lived flow & X25519 keys (local port {})",
                peer.local_addr().map(|a| a.port()).unwrap_or(0)
            );
        }
        let _ = stdout.flush();
    }
}

fn run_demo(
    dna: NetworkDna,
    count: usize,
    apply_delay: bool,
    quiet: bool,
    telemetry_path: Option<String>,
) {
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

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode = String::from("demo");
    let mut dna_path: Option<String> = None;
    let mut bind_addr = String::from("0.0.0.0:4443");
    let mut target_addr: Option<String> = None;
    let mut encap = Encapsulation::Raw;
    let mut rotate_every: usize = 0;
    let mut out_dir = String::from("received");
    let mut single_msg: Option<String> = None;
    let mut file_path: Option<String> = None;
    let mut telemetry_path: Option<String> = None;
    let mut count: usize = 5;
    let mut apply_delay = true;
    let mut quiet = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--dna" if i + 1 < args.len() => {
                dna_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_addr = Some(args[i + 1].clone());
                i += 2;
            }
            "--encap" if i + 1 < args.len() => {
                encap = match args[i + 1].as_str() {
                    "tls" => Encapsulation::TlsRecord,
                    "raw" => Encapsulation::Raw,
                    other => {
                        eprintln!("Unknown --encap '{other}'. Expected: raw | tls");
                        std::process::exit(1);
                    }
                };
                i += 2;
            }
            "--rotate-every" if i + 1 < args.len() => {
                rotate_every = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = args[i + 1].clone();
                i += 2;
            }
            "--msg" if i + 1 < args.len() => {
                single_msg = Some(args[i + 1].clone());
                i += 2;
            }
            "--file" if i + 1 < args.len() => {
                file_path = Some(args[i + 1].clone());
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
            "--help" | "-h" => {
                print_usage();
                return;
            }
            _ => {
                i += 1;
            }
        }
    }

    let dna_path = match dna_path {
        Some(p) => p,
        None => {
            print_usage();
            std::process::exit(1);
        }
    };

    let dna = if dna_path == "-" {
        NetworkDna::from_stdin().unwrap_or_else(|e| {
            eprintln!("Failed to load Network DNA from stdin: {e:?}");
            std::process::exit(1);
        })
    } else {
        NetworkDna::from_file(Path::new(&dna_path)).unwrap_or_else(|e| {
            eprintln!("Failed to load Network DNA from '{dna_path}': {e:?}");
            std::process::exit(1);
        })
    };

    match mode.as_str() {
        "listen" => run_listen(&bind_addr, dna, encap, &out_dir),
        "send" => {
            let target = target_addr.unwrap_or_else(|| {
                eprintln!("Missing --target <ip:port> for send mode.");
                print_usage();
                std::process::exit(1);
            });
            run_send(&target, dna, encap, rotate_every, single_msg, file_path, apply_delay);
        }
        "demo" => run_demo(dna, count, apply_delay, quiet, telemetry_path),
        other => {
            eprintln!("Unknown mode '{other}'. Expected: listen | send | demo");
            print_usage();
            std::process::exit(1);
        }
    }
}
