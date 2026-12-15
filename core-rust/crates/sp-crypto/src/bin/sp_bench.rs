//! Silent-Pulse Rust Cryptography Throughput & Latency Benchmark (`sp-bench`).

use std::time::Instant;

use sp_crypto::aead;
use sp_crypto::double_ratchet::DoubleRatchetSession;
use sp_crypto::frame::{self, FLAG_DATA};
use sp_crypto::ratchet::SessionRatchet;
use sp_crypto::rng;
use sp_crypto::x25519::EphemeralKeyPair;

fn main() {
    println!("=== Silent-Pulse Pure-Rust Crypto Benchmark ===");

    // 1. X25519 Ephemeral Key Exchange (200 iterations)
    let x25519_iters = 200usize;
    let peer_kp = EphemeralKeyPair::from_secret_bytes(rng::random_32().unwrap());
    let peer_pub = peer_kp.public_bytes();
    let t0 = Instant::now();
    for _ in 0..x25519_iters {
        let kp = EphemeralKeyPair::from_secret_bytes([0x33u8; 32]);
        let _ = std::hint::black_box(kp.diffie_hellman(&peer_pub));
    }
    let x25519_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / (x25519_iters as f64);
    println!("X25519 KeyGen+ECDH    : {:>8.1} us/op  ({:.0} handshakes/sec)", x25519_us, 1_000_000.0 / x25519_us);

    // 2. ChaCha20-Poly1305 AEAD throughput (1 KB payloads x 20,000 = 20 MB)
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let aad = [0x33u8; 12];
    let payload = vec![0xABu8; 1024];
    let aead_iters = 20_000usize;
    let t1 = Instant::now();
    for _ in 0..aead_iters {
        let (ct, tag) = aead::seal(&key, &nonce, &aad, &payload);
        let _ = std::hint::black_box((ct.len(), tag[0]));
    }
    let aead_sec = t1.elapsed().as_secs_f64();
    let aead_mb_s = (aead_iters * payload.len()) as f64 / (1024.0 * 1024.0) / aead_sec;
    println!("ChaCha20-Poly1305     : {:>8.2} MB/s   (1 KB blocks)", aead_mb_s);

    // 3. RFC 9001 Header-Protected Frame Seal+Open (10,000 roundtrips)
    let shared = [0x77u8; 32];
    let mut tx = SessionRatchet::from_shared_secret(&shared, b"b", b"bench");
    let mut rx = SessionRatchet::from_shared_secret(&shared, b"b", b"bench");
    let msg = [0x42u8; 256];
    let frame_iters = 10_000usize;
    let t2 = Instant::now();
    for _ in 0..frame_iters {
        let f = frame::seal_frame(&mut tx, FLAG_DATA, &msg).unwrap();
        let d = frame::open_frame(&mut rx, &f).unwrap();
        let _ = std::hint::black_box(d.plaintext.len());
    }
    let frame_sec = t2.elapsed().as_secs_f64();
    println!(
        "Protected Frame RT    : {:>8.0} frames/sec ({:.1} us/roundtrip)",
        frame_iters as f64 / frame_sec,
        frame_sec * 1_000_000.0 / (frame_iters as f64)
    );

    // 4. Signal Double Ratchet alternating turns (100 full DH turns)
    let bob_kp = EphemeralKeyPair::from_secret_bytes(rng::random_32().unwrap());
    let mut alice = DoubleRatchetSession::init_initiator(shared, bob_kp.public_bytes()).unwrap();
    let mut bob = DoubleRatchetSession::init_responder(shared, bob_kp);
    let dr_turns = 100usize;
    let t3 = Instant::now();
    for _ in 0..dr_turns {
        let m1 = alice.encrypt(b"ping", b"ad").unwrap();
        let _ = bob.decrypt(&m1, b"ad").unwrap();
        let m2 = bob.encrypt(b"pong", b"ad").unwrap();
        let _ = alice.decrypt(&m2, b"ad").unwrap();
    }
    let dr_us = t3.elapsed().as_secs_f64() * 1_000_000.0 / ((dr_turns * 2) as f64);
    println!("Double Ratchet DH Turn: {:>8.1} us/turn", dr_us);
}
