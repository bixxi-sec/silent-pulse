//! Isolated Loopback UDP Covert Channel Transport (`CovertPeer`).
//!
//! Performs an ephemeral X25519 handshake over a local UDP socket (`127.0.0.1`),
//! establishes directional Forward-Secrecy ratchets (`c2s` and `s2c`), and
//! exchanges ChaCha20-Poly1305 encrypted frames whose sizes and timing delays
//! mimic the Network DNA learned by `core-cpp`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use sp_crypto::frame::FRAME_OVERHEAD;
use sp_crypto::ratchet::SessionRatchet;
use sp_crypto::rng;
use sp_crypto::shaping::{self, ShapingError, SHAPE_LEN_PREFIX};
use sp_crypto::x25519::{EphemeralKeyPair, KEY_LEN};

use crate::mimic::AdaptiveMimic;

const HANDSHAKE_MAGIC: &[u8; 4] = b"SPH1";
const HANDSHAKE_LEN: usize = 4 + KEY_LEN;
const SESSION_SALT: &[u8] = b"silent-pulse-v1-lab-salt";
const CTX_C2S: &[u8] = b"silent-pulse-v1-c2s";
const CTX_S2C: &[u8] = b"silent-pulse-v1-s2c";

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    HandshakeFailed(&'static str),
    Crypto(ShapingError),
}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ShapingError> for TransportError {
    fn from(e: ShapingError) -> Self {
        Self::Crypto(e)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SendMetrics {
    pub plaintext_len: usize,
    pub wire_frame_len: usize,
    pub delay_us: u64,
    pub shannon_entropy: f64,
}

pub struct CovertPeer {
    socket: UdpSocket,
    peer_addr: SocketAddr,
    tx_ratchet: SessionRatchet,
    rx_ratchet: SessionRatchet,
    mimic: AdaptiveMimic,
}

impl CovertPeer {
    /// Initiates a covert session with `responder_addr` on local loopback.
    pub fn connect_loopback(
        responder_addr: SocketAddr,
        mimic: AdaptiveMimic,
    ) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        let secret = rng::random_32().map_err(|_| TransportError::HandshakeFailed("rng failed"))?;
        let kp = EphemeralKeyPair::from_secret_bytes(secret);

        let mut hello = [0u8; HANDSHAKE_LEN];
        hello[..4].copy_from_slice(HANDSHAKE_MAGIC);
        hello[4..].copy_from_slice(&kp.public_bytes());
        socket.send_to(&hello, responder_addr)?;

        let mut reply = [0u8; HANDSHAKE_LEN];
        let (n, from) = socket.recv_from(&mut reply)?;
        if n != HANDSHAKE_LEN || &reply[..4] != HANDSHAKE_MAGIC {
            return Err(TransportError::HandshakeFailed("invalid responder hello"));
        }

        let mut peer_pub = [0u8; KEY_LEN];
        peer_pub.copy_from_slice(&reply[4..]);
        let shared = kp
            .diffie_hellman(&peer_pub)
            .ok_or(TransportError::HandshakeFailed("low-order peer key"))?;

        Ok(Self {
            socket,
            peer_addr: from,
            tx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_C2S),
            rx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_S2C),
            mimic,
        })
    }

    /// Accepts a single incoming covert session on an already-bound loopback UDP socket.
    pub fn accept_loopback(
        socket: UdpSocket,
        mimic: AdaptiveMimic,
    ) -> Result<Self, TransportError> {
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        let mut hello = [0u8; HANDSHAKE_LEN];
        let (n, peer_addr) = socket.recv_from(&mut hello)?;
        if n != HANDSHAKE_LEN || &hello[..4] != HANDSHAKE_MAGIC {
            return Err(TransportError::HandshakeFailed("invalid initiator hello"));
        }

        let mut peer_pub = [0u8; KEY_LEN];
        peer_pub.copy_from_slice(&hello[4..]);

        let secret = rng::random_32().map_err(|_| TransportError::HandshakeFailed("rng failed"))?;
        let kp = EphemeralKeyPair::from_secret_bytes(secret);
        let shared = kp
            .diffie_hellman(&peer_pub)
            .ok_or(TransportError::HandshakeFailed("low-order peer key"))?;

        let mut reply = [0u8; HANDSHAKE_LEN];
        reply[..4].copy_from_slice(HANDSHAKE_MAGIC);
        reply[4..].copy_from_slice(&kp.public_bytes());
        socket.send_to(&reply, peer_addr)?;

        Ok(Self {
            socket,
            peer_addr,
            tx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_S2C),
            rx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_C2S),
            mimic,
        })
    }

    /// Encrypts, shapes to a Network DNA packet size, optionally sleeps for a
    /// Network DNA inter-arrival delay, and transmits the frame over UDP.
    pub fn send_mimicked(
        &mut self,
        plaintext: &[u8],
        apply_delay: bool,
    ) -> Result<SendMetrics, TransportError> {
        let min_frame = FRAME_OVERHEAD + SHAPE_LEN_PREFIX + plaintext.len();
        let target_size = self.mimic.sample_packet_size(min_frame);
        let delay = self.mimic.sample_inter_arrival();

        if apply_delay {
            thread::sleep(delay);
        }

        let frame = shaping::seal_shaped_frame(&mut self.tx_ratchet, plaintext, target_size)?;
        let entropy = shaping::shannon_entropy(&frame);
        self.socket.send_to(&frame, self.peer_addr)?;

        Ok(SendMetrics {
            plaintext_len: plaintext.len(),
            wire_frame_len: frame.len(),
            delay_us: delay.as_micros() as u64,
            shannon_entropy: entropy,
        })
    }

    /// Receives, authenticates, decrypts, and unpads a shaped covert frame.
    pub fn recv_mimicked(&mut self) -> Result<(Vec<u8>, usize), TransportError> {
        let mut buf = [0u8; 2048];
        let (n, _) = self.socket.recv_from(&mut buf)?;
        let plaintext = shaping::open_shaped_frame(&mut self.rx_ratchet, &buf[..n])?;
        Ok((plaintext, n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dna::NetworkDna;

    fn test_mimic() -> AdaptiveMimic {
        let json = r#"{
  "schema_version": "1.0",
  "packet_size_bytes": {
    "count": 4, "min": 128.0, "max": 512.0, "mean": 280.0,
    "stddev": 90.0, "p50": 256.0, "p90": 480.0, "p99": 510.0
  },
  "inter_arrival_us": {
    "count": 3, "min": 2000.0, "max": 6000.0, "mean": 4000.0,
    "stddev": 1500.0, "p50": 4000.0, "p90": 5800.0, "p99": 6000.0
  },
  "packet_size_histogram": [
    {"min": 129, "max": 256, "count": 2},
    {"min": 257, "max": 512, "count": 2}
  ],
  "inter_arrival_us_histogram": [
    {"min": 1001, "max": 10000, "count": 3}
  ]
}"#;
        AdaptiveMimic::new(NetworkDna::from_json_str(json).unwrap())
    }

    #[test]
    fn loopback_end_to_end_mimicked_transfer() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server_mimic = test_mimic();

        let server_thread = thread::spawn(move || {
            let mut peer = CovertPeer::accept_loopback(server_sock, server_mimic).unwrap();
            let (msg1, wire1) = peer.recv_mimicked().unwrap();
            assert_eq!(msg1, b"hello from silent-pulse initiator");
            assert!((129..=512).contains(&wire1));

            let (msg2, wire2) = peer.recv_mimicked().unwrap();
            assert_eq!(msg2, b"second ratcheted payload");
            assert!((129..=512).contains(&wire2));

            // Bidirectional reply
            peer.send_mimicked(b"ack-from-responder", false).unwrap();
        });

        let mut client = CovertPeer::connect_loopback(server_addr, test_mimic()).unwrap();
        let m1 = client
            .send_mimicked(b"hello from silent-pulse initiator", true)
            .unwrap();
        assert!((129..=512).contains(&m1.wire_frame_len));

        let m2 = client
            .send_mimicked(b"second ratcheted payload", true)
            .unwrap();
        assert!((129..=512).contains(&m2.wire_frame_len));

        let (reply, reply_wire) = client.recv_mimicked().unwrap();
        assert_eq!(reply, b"ack-from-responder");
        assert!((129..=512).contains(&reply_wire));

        server_thread.join().unwrap();
    }
}
