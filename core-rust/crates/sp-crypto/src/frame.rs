//! Authenticated binary framing with sliding-window replay protection.
//!
//! Wire format (28 bytes overhead):
//! ```text
//! +-----------+-------+-----------------+-------------+------------------+------------------+
//! | version:1 | flg:1 | counter:8 (BE)  | len:2 (BE)  | ciphertext:len   | poly1305_tag:16  |
//! +-----------+-------+-----------------+-------------+------------------+------------------+
//! |<------------ 12-byte Header (AAD) --------------->|
//! ```

use crate::aead::{self, TAG_LEN};
use crate::ratchet::{ReplayError, SessionRatchet};

pub const FRAME_VERSION: u8 = 0x01;
pub const FRAME_HEADER_LEN: usize = 12;
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + TAG_LEN;

pub const FLAG_DATA: u8 = 0x00;
pub const FLAG_SHAPED: u8 = 0x01;
pub const FLAG_CONTROL: u8 = 0x02;
pub const FLAG_CHAFF: u8 = 0x04;
pub const FLAG_FRAGMENT: u8 = 0x08;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    PayloadTooLarge,
    FrameTooShort,
    UnsupportedVersion(u8),
    LengthMismatch,
    ReplayDetected,
    CounterOutOfWindow,
    AuthenticationFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub version: u8,
    pub flags: u8,
    pub counter: u64,
    pub plaintext: Vec<u8>,
}

/// Encrypts `plaintext` into a Silent-Pulse binary frame using the next ratchet key
/// and applies RFC 9001-style ChaCha20 Header Protection to mask the 12-byte header.
pub fn seal_frame(
    ratchet: &mut SessionRatchet,
    flags: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, FrameError> {
    let payload_len = u16::try_from(plaintext.len()).map_err(|_| FrameError::PayloadTooLarge)?;
    let mk = ratchet.next_message_key();

    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = FRAME_VERSION;
    header[1] = flags;
    header[2..10].copy_from_slice(&mk.counter.to_be_bytes());
    header[10..12].copy_from_slice(&payload_len.to_be_bytes());

    let (ciphertext, tag) = aead::seal(&mk.key, &mk.nonce, &header, plaintext);

    // Mask the 12-byte header with a ChaCha20 keystream sampled from the 16-byte Poly1305 tag
    let mask = aead::chacha20_header_mask(ratchet.hp_key(), &tag);
    let mut masked_header = [0u8; FRAME_HEADER_LEN];
    for i in 0..FRAME_HEADER_LEN {
        masked_header[i] = header[i] ^ mask[i];
    }

    let mut frame = Vec::with_capacity(FRAME_OVERHEAD + ciphertext.len());
    frame.extend_from_slice(&masked_header);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&tag);
    Ok(frame)
}

/// Unmasks the protected 12-byte header, authenticates, and decrypts a Silent-Pulse frame.
/// Only mutates `ratchet` after header, replay-window, and AEAD checks all pass.
pub fn open_frame(
    ratchet: &mut SessionRatchet,
    raw_frame: &[u8],
) -> Result<DecodedFrame, FrameError> {
    if raw_frame.len() < FRAME_OVERHEAD {
        return Err(FrameError::FrameTooShort);
    }

    let tag_offset = raw_frame.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&raw_frame[tag_offset..]);

    // Remove RFC 9001-style ChaCha20 header protection mask
    let mask = aead::chacha20_header_mask(ratchet.hp_key(), &tag);
    let mut header = [0u8; FRAME_HEADER_LEN];
    for i in 0..FRAME_HEADER_LEN {
        header[i] = raw_frame[i] ^ mask[i];
    }

    let version = header[0];
    if version != FRAME_VERSION {
        return Err(FrameError::UnsupportedVersion(version));
    }

    let flags = header[1];
    let counter = u64::from_be_bytes([
        header[2], header[3], header[4], header[5],
        header[6], header[7], header[8], header[9],
    ]);
    let payload_len = u16::from_be_bytes([header[10], header[11]]) as usize;

    if raw_frame.len() != FRAME_OVERHEAD + payload_len {
        return Err(FrameError::LengthMismatch);
    }

    if let Err(e) = ratchet.check_replay(counter) {
        return Err(match e {
            ReplayError::Duplicate => FrameError::ReplayDetected,
            ReplayError::TooOld => FrameError::CounterOutOfWindow,
        });
    }

    let mk = ratchet
        .peek_key_for_counter(counter)
        .ok_or(FrameError::CounterOutOfWindow)?;

    let ciphertext = &raw_frame[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload_len];
    let plaintext = aead::open(&mk.key, &mk.nonce, &header, ciphertext, &tag)
        .map_err(|_| FrameError::AuthenticationFailed)?;

    // Commit ratchet advance and replay bitmap only after valid AEAD tag
    ratchet.commit_counter(counter);

    Ok(DecodedFrame {
        version,
        flags,
        counter,
        plaintext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::random_32;
    use crate::x25519::EphemeralKeyPair;

    #[test]
    fn seal_open_out_of_order_and_tamper_resilience() {
        let alice = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());
        let bob = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());
        let shared = alice.diffie_hellman(&bob.public_bytes()).unwrap();

        let mut tx = SessionRatchet::from_shared_secret(&shared, b"salt", b"sp-frame-test");
        let mut rx = SessionRatchet::from_shared_secret(&shared, b"salt", b"sp-frame-test");

        let frame0 = seal_frame(&mut tx, FLAG_DATA, b"msg-0").unwrap();
        let frame1 = seal_frame(&mut tx, FLAG_CONTROL, b"msg-1").unwrap();
        let frame2 = seal_frame(&mut tx, FLAG_DATA, b"msg-2").unwrap();

        // Header protection: consecutive wire headers must be masked and distinct
        assert_ne!(&frame0[..FRAME_HEADER_LEN], &frame2[..FRAME_HEADER_LEN]);

        // Tampered header must fail and not mutate rx state
        let mut tampered = frame1.clone();
        tampered[1] ^= 0xFF;
        assert_eq!(open_frame(&mut rx, &tampered), Err(FrameError::AuthenticationFailed));
        assert_eq!(rx.counter(), 0);

        // Out-of-order delivery: #2 -> #0 -> #1
        let d2 = open_frame(&mut rx, &frame2).unwrap();
        assert_eq!(d2.plaintext, b"msg-2");

        let d0 = open_frame(&mut rx, &frame0).unwrap();
        assert_eq!(d0.plaintext, b"msg-0");

        let d1 = open_frame(&mut rx, &frame1).unwrap();
        assert_eq!(d1.plaintext, b"msg-1");

        // Replay must be rejected
        assert_eq!(open_frame(&mut rx, &frame0), Err(FrameError::ReplayDetected));
    }
}
