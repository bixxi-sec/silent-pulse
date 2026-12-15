//! Isolated Loopback UDP Covert Channel Transport (`CovertPeer`).
//!
//! Uses a signatureless ephemeral X25519 handshake (no static ASCII magic bytes;
//! HMAC-authenticated and padded to Network DNA packet sizes), directional
//! Forward-Secrecy ratchets with 64-bit sliding-window replay protection,
//! cover traffic (`FLAG_CHAFF`), and transparent fragmentation/reassembly.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use sp_crypto::fragment::{self, FragmentError, FragmentReassembler};
use sp_crypto::frame::{FLAG_CHAFF, FLAG_FRAGMENT, FLAG_SHAPED, FRAME_OVERHEAD};
use sp_crypto::hkdf::hmac_sha256;
use sp_crypto::ratchet::SessionRatchet;
use sp_crypto::rng;
use sp_crypto::shaping::{self, ShapingError, SHAPE_LEN_PREFIX};
use sp_crypto::x25519::{EphemeralKeyPair, KEY_LEN};

use crate::mimic::AdaptiveMimic;

const HANDSHAKE_AUTH_LEN: usize = 16;
const HANDSHAKE_MIN_LEN: usize = KEY_LEN + HANDSHAKE_AUTH_LEN;
const HANDSHAKE_DOMAIN_KEY: &[u8] = b"silent-pulse-v2-signatureless-hs";
const SESSION_SALT: &[u8] = b"silent-pulse-v2-lab-salt";
const CTX_C2S: &[u8] = b"silent-pulse-v2-c2s";
const CTX_S2C: &[u8] = b"silent-pulse-v2-s2c";

const TLS_APP_DATA_HEADER: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_RECORD_HEADER_LEN: usize = 5;

/// Outer wire encapsulation format for Silent-Pulse packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Encapsulation {
    /// Raw header-protected binary frames over UDP.
    #[default]
    Raw,
    /// Wraps each frame in a 5-byte TLS 1.3 Application Data record header (`17 03 03 <len>`).
    TlsRecord,
}

fn wrap_wire(encap: Encapsulation, payload: &[u8]) -> Vec<u8> {
    match encap {
        Encapsulation::Raw => payload.to_vec(),
        Encapsulation::TlsRecord => {
            let len = payload.len() as u16;
            let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload.len());
            out.extend_from_slice(&TLS_APP_DATA_HEADER);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
    }
}

fn unwrap_wire(encap: Encapsulation, raw: &[u8]) -> Option<&[u8]> {
    match encap {
        Encapsulation::Raw => Some(raw),
        Encapsulation::TlsRecord => {
            if raw.len() < TLS_RECORD_HEADER_LEN || raw[..3] != TLS_APP_DATA_HEADER {
                return None;
            }
            let declared = u16::from_be_bytes([raw[3], raw[4]]) as usize;
            if raw.len() != TLS_RECORD_HEADER_LEN + declared {
                return None;
            }
            Some(&raw[TLS_RECORD_HEADER_LEN..])
        }
    }
}

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    HandshakeFailed(&'static str),
    Crypto(ShapingError),
    Fragment(FragmentError),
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

impl From<FragmentError> for TransportError {
    fn from(e: FragmentError) -> Self {
        Self::Fragment(e)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SendMetrics {
    pub plaintext_len: usize,
    pub wire_frame_len: usize,
    pub delay_us: u64,
    pub shannon_entropy: f64,
}

fn ct_eq_16(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 16 || b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Builds a signatureless handshake packet: `[x25519_pub:32][hmac_tag:16][random_dna_padding]`.
fn build_handshake_packet(pub_key: &[u8; KEY_LEN], mimic: &AdaptiveMimic) -> Result<Vec<u8>, TransportError> {
    let target_len = mimic.sample_packet_size(HANDSHAKE_MIN_LEN);
    let mac = hmac_sha256(HANDSHAKE_DOMAIN_KEY, pub_key);

    let mut pkt = vec![0u8; target_len];
    pkt[..KEY_LEN].copy_from_slice(pub_key);
    pkt[KEY_LEN..HANDSHAKE_MIN_LEN].copy_from_slice(&mac[..HANDSHAKE_AUTH_LEN]);
    if target_len > HANDSHAKE_MIN_LEN {
        rng::fill_random(&mut pkt[HANDSHAKE_MIN_LEN..])
            .map_err(|_| TransportError::HandshakeFailed("rng failed"))?;
    }
    Ok(pkt)
}

/// Verifies a signatureless handshake packet and extracts the peer's X25519 public key.
fn verify_handshake_packet(raw: &[u8]) -> Result<[u8; KEY_LEN], TransportError> {
    if raw.len() < HANDSHAKE_MIN_LEN {
        return Err(TransportError::HandshakeFailed("handshake packet too short"));
    }
    let mut peer_pub = [0u8; KEY_LEN];
    peer_pub.copy_from_slice(&raw[..KEY_LEN]);
    let expected = hmac_sha256(HANDSHAKE_DOMAIN_KEY, &peer_pub);
    if !ct_eq_16(&expected[..HANDSHAKE_AUTH_LEN], &raw[KEY_LEN..HANDSHAKE_MIN_LEN]) {
        return Err(TransportError::HandshakeFailed("handshake auth tag mismatch"));
    }
    Ok(peer_pub)
}

pub struct CovertPeer {
    socket: UdpSocket,
    peer_addr: SocketAddr,
    tx_ratchet: SessionRatchet,
    rx_ratchet: SessionRatchet,
    mimic: AdaptiveMimic,
    encap: Encapsulation,
    reassembler: FragmentReassembler,
    next_msg_id: u16,
}

impl CovertPeer {
    /// Initiates a signatureless covert session with `responder_addr` over any UDP interface.
    pub fn connect_with_encap(
        bind_addr: &str,
        responder_addr: SocketAddr,
        mimic: AdaptiveMimic,
        encap: Encapsulation,
        read_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_read_timeout(read_timeout)?;

        let secret = rng::random_32().map_err(|_| TransportError::HandshakeFailed("rng failed"))?;
        let kp = EphemeralKeyPair::from_secret_bytes(secret);

        let hello = wrap_wire(encap, &build_handshake_packet(&kp.public_bytes(), &mimic)?);
        socket.send_to(&hello, responder_addr)?;

        let mut reply_buf = [0u8; 2048];
        let (n, from) = socket.recv_from(&mut reply_buf)?;
        let unwrapped = unwrap_wire(encap, &reply_buf[..n])
            .ok_or(TransportError::HandshakeFailed("invalid encapsulation on reply"))?;
        let peer_pub = verify_handshake_packet(unwrapped)?;

        let shared = kp
            .diffie_hellman(&peer_pub)
            .ok_or(TransportError::HandshakeFailed("low-order peer key"))?;

        Ok(Self {
            socket,
            peer_addr: from,
            tx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_C2S),
            rx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_S2C),
            mimic,
            encap,
            reassembler: FragmentReassembler::new(),
            next_msg_id: 1,
        })
    }

    pub fn connect(
        bind_addr: &str,
        responder_addr: SocketAddr,
        mimic: AdaptiveMimic,
        read_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        Self::connect_with_encap(bind_addr, responder_addr, mimic, Encapsulation::Raw, read_timeout)
    }

    /// Initiates a signatureless covert session with `responder_addr` on local loopback.
    pub fn connect_loopback(
        responder_addr: SocketAddr,
        mimic: AdaptiveMimic,
    ) -> Result<Self, TransportError> {
        Self::connect("127.0.0.1:0", responder_addr, mimic, Some(Duration::from_secs(5)))
    }

    /// Accepts a single incoming signatureless covert session on an already-bound UDP socket.
    pub fn accept_socket_with_encap(
        socket: UdpSocket,
        mimic: AdaptiveMimic,
        encap: Encapsulation,
        read_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        socket.set_read_timeout(read_timeout)?;

        let mut hello_buf = [0u8; 2048];
        let (peer_pub, peer_addr) = loop {
            let (n, addr) = socket.recv_from(&mut hello_buf)?;
            if let Some(unwrapped) = unwrap_wire(encap, &hello_buf[..n]) {
                if let Ok(pk) = verify_handshake_packet(unwrapped) {
                    break (pk, addr);
                }
            }
        };

        let secret = rng::random_32().map_err(|_| TransportError::HandshakeFailed("rng failed"))?;
        let kp = EphemeralKeyPair::from_secret_bytes(secret);
        let shared = kp
            .diffie_hellman(&peer_pub)
            .ok_or(TransportError::HandshakeFailed("low-order peer key"))?;

        let reply = wrap_wire(encap, &build_handshake_packet(&kp.public_bytes(), &mimic)?);
        socket.send_to(&reply, peer_addr)?;

        Ok(Self {
            socket,
            peer_addr,
            tx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_S2C),
            rx_ratchet: SessionRatchet::from_shared_secret(&shared, SESSION_SALT, CTX_C2S),
            mimic,
            encap,
            reassembler: FragmentReassembler::new(),
            next_msg_id: 1,
        })
    }

    pub fn accept_socket(
        socket: UdpSocket,
        mimic: AdaptiveMimic,
        read_timeout: Option<Duration>,
    ) -> Result<Self, TransportError> {
        Self::accept_socket_with_encap(socket, mimic, Encapsulation::Raw, read_timeout)
    }

    /// Accepts a single incoming signatureless covert session on a bound loopback UDP socket.
    pub fn accept_loopback(
        socket: UdpSocket,
        mimic: AdaptiveMimic,
    ) -> Result<Self, TransportError> {
        Self::accept_socket(socket, mimic, Some(Duration::from_secs(5)))
    }

    /// Consumes the peer and returns the underlying UDP socket so a listener can
    /// immediately accept a fresh rotated short-lived session on the same port.
    pub fn into_socket(self) -> UdpSocket {
        self.socket
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn encapsulation(&self) -> Encapsulation {
        self.encap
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
        let wire = wrap_wire(self.encap, &frame);
        let entropy = shaping::shannon_entropy(&wire);
        self.socket.send_to(&wire, self.peer_addr)?;

        Ok(SendMetrics {
            plaintext_len: plaintext.len(),
            wire_frame_len: wire.len(),
            delay_us: delay.as_micros() as u64,
            shannon_entropy: entropy,
        })
    }

    /// Transmits an encrypted cover-traffic (chaff) packet matching the Network DNA.
    pub fn send_chaff(&mut self, apply_delay: bool) -> Result<SendMetrics, TransportError> {
        let min_frame = FRAME_OVERHEAD + SHAPE_LEN_PREFIX;
        let target_size = self.mimic.sample_packet_size(min_frame);
        let delay = self.mimic.sample_inter_arrival();

        if apply_delay {
            thread::sleep(delay);
        }

        let frame = shaping::seal_chaff_frame(&mut self.tx_ratchet, target_size)?;
        let wire = wrap_wire(self.encap, &frame);
        let entropy = shaping::shannon_entropy(&wire);
        self.socket.send_to(&wire, self.peer_addr)?;

        Ok(SendMetrics {
            plaintext_len: 0,
            wire_frame_len: wire.len(),
            delay_us: delay.as_micros() as u64,
            shannon_entropy: entropy,
        })
    }

    /// Automatically fragments an arbitrary payload into DNA-sized encrypted packets.
    pub fn send_fragmented(
        &mut self,
        payload: &[u8],
        max_chunk_payload: usize,
        apply_delay: bool,
    ) -> Result<Vec<SendMetrics>, TransportError> {
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);

        let frags = fragment::split_fragments(msg_id, payload, max_chunk_payload)?;
        let mut metrics = Vec::with_capacity(frags.len());

        for frag in frags {
            let min_frame = FRAME_OVERHEAD + SHAPE_LEN_PREFIX + frag.len();
            let target_size = self.mimic.sample_packet_size(min_frame);
            let delay = self.mimic.sample_inter_arrival();

            if apply_delay {
                thread::sleep(delay);
            }

            let frame = shaping::seal_shaped_frame_with_flags(
                &mut self.tx_ratchet,
                FLAG_SHAPED | FLAG_FRAGMENT,
                &frag,
                target_size,
            )?;
            let wire = wrap_wire(self.encap, &frame);
            let entropy = shaping::shannon_entropy(&wire);
            self.socket.send_to(&wire, self.peer_addr)?;

            metrics.push(SendMetrics {
                plaintext_len: frag.len(),
                wire_frame_len: wire.len(),
                delay_us: delay.as_micros() as u64,
                shannon_entropy: entropy,
            });
        }
        Ok(metrics)
    }

    /// Receives, authenticates, decrypts, and unpads the next real payload.
    /// Automatically ignores stray/duplicated packets (e.g. duplicate handshake or
    /// replayed UDP frames on bridged interfaces), discards encrypted chaff (`FLAG_CHAFF`),
    /// and transparently reassembles fragmented messages (`FLAG_FRAGMENT`).
    pub fn recv_mimicked(&mut self) -> Result<(Vec<u8>, usize), TransportError> {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = self.socket.recv_from(&mut buf)?;
            if from != self.peer_addr {
                continue;
            }
            let Some(unwrapped) = unwrap_wire(self.encap, &buf[..n]) else {
                continue;
            };
            let (flags, plaintext) = match shaping::open_shaped_frame_with_flags(&mut self.rx_ratchet, unwrapped) {
                Ok(v) => v,
                Err(_) => {
                    // Ignore duplicate handshake copies, replayed UDP duplicates, or forged packets
                    // without tearing down the live session.
                    continue;
                }
            };

            if (flags & FLAG_CHAFF) != 0 {
                // Authenticated cover traffic; silently ignore and wait for real data
                continue;
            }
            if (flags & FLAG_FRAGMENT) != 0 {
                if let Some((_msg_id, full_payload)) = self.reassembler.insert(&plaintext)? {
                    return Ok((full_payload, n));
                }
                continue;
            }
            return Ok((plaintext, n));
        }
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
    fn loopback_signatureless_chaff_and_fragmented_transfer() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server_mimic = test_mimic();

        let large_blob: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let expected_blob = large_blob.clone();

        let server_thread = thread::spawn(move || {
            let mut peer = CovertPeer::accept_loopback(server_sock, server_mimic).unwrap();

            // Chaff packet sent before msg1 should be silently skipped
            let (msg1, wire1) = peer.recv_mimicked().unwrap();
            assert_eq!(msg1, b"hello signatureless silent-pulse");
            assert!((129..=512).contains(&wire1));

            // Fragmented 600-byte blob reassembled transparently
            let (reassembled, _) = peer.recv_mimicked().unwrap();
            assert_eq!(reassembled, expected_blob);

            peer.send_mimicked(b"ack-v2", false).unwrap();
        });

        let mut client = CovertPeer::connect_loopback(server_addr, test_mimic()).unwrap();
        let chaff = client.send_chaff(false).unwrap();
        assert_eq!(chaff.plaintext_len, 0);
        assert!((129..=512).contains(&chaff.wire_frame_len));

        let m1 = client
            .send_mimicked(b"hello signatureless silent-pulse", false)
            .unwrap();
        assert!((129..=512).contains(&m1.wire_frame_len));

        let frag_metrics = client.send_fragmented(&large_blob, 100, false).unwrap();
        assert_eq!(frag_metrics.len(), 6);

        let (reply, _) = client.recv_mimicked().unwrap();
        assert_eq!(reply, b"ack-v2");

        server_thread.join().unwrap();
    }

    #[test]
    fn tls_encapsulation_and_ephemeral_flow_rotation() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let server_thread = thread::spawn(move || {
            // Session 1
            let mut peer1 = CovertPeer::accept_socket_with_encap(
                server_sock,
                test_mimic(),
                Encapsulation::TlsRecord,
                Some(Duration::from_secs(5)),
            )
            .unwrap();
            let port1 = peer1.peer_addr().port();
            let (m1, _) = peer1.recv_mimicked().unwrap();
            assert_eq!(m1, b"flow-1-msg");
            peer1.send_mimicked(b"ok1", false).unwrap();

            // Rotate: reuse bound socket to accept fresh short-lived Session 2
            let sock = peer1.into_socket();
            let mut peer2 = CovertPeer::accept_socket_with_encap(
                sock,
                test_mimic(),
                Encapsulation::TlsRecord,
                Some(Duration::from_secs(5)),
            )
            .unwrap();
            let port2 = peer2.peer_addr().port();
            assert_ne!(port1, port2, "rotated session should use a fresh ephemeral port");
            let (m2, _) = peer2.recv_mimicked().unwrap();
            assert_eq!(m2, b"flow-2-msg");
            peer2.send_mimicked(b"ok2", false).unwrap();
        });

        // Client Flow 1
        let mut c1 = CovertPeer::connect_with_encap(
            "127.0.0.1:0",
            server_addr,
            test_mimic(),
            Encapsulation::TlsRecord,
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        c1.send_mimicked(b"flow-1-msg", false).unwrap();
        assert_eq!(c1.recv_mimicked().unwrap().0, b"ok1");
        drop(c1);

        // Client Flow 2 (new ephemeral UDP source port + new X25519 keypair)
        let mut c2 = CovertPeer::connect_with_encap(
            "127.0.0.1:0",
            server_addr,
            test_mimic(),
            Encapsulation::TlsRecord,
            Some(Duration::from_secs(5)),
        )
        .unwrap();
        c2.send_mimicked(b"flow-2-msg", false).unwrap();
        assert_eq!(c2.recv_mimicked().unwrap().0, b"ok2");

        server_thread.join().unwrap();
    }
}
