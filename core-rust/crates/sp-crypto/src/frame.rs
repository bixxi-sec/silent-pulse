//! Silent-Pulse Authenticated Binary Framing.
//!
//! Wire format (28 bytes total overhead):
//! ```text
//! +-----------+-------+-----------------+-------------+------------------+------------------+
//! | version:1 | flg:1 | counter:8 (BE)  | len:2 (BE)  | ciphertext:len   | poly1305_tag:16  |
//! +-----------+-------+-----------------+-------------+------------------+------------------+
//! |<------------ 12-byte Header (AAD) --------------->|
//! ```

use crate::aead::{self, TAG_LEN};
use crate::ratchet::SessionRatchet;

pub const FRAME_VERSION: u8 = 0x01;
pub const FRAME_HEADER_LEN: usize = 12;
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + TAG_LEN;

pub const FLAG_DATA: u8 = 0x00;
pub const FLAG_SHAPED: u8 = 0x01;
pub const FLAG_CONTROL: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    PayloadTooLarge,
    FrameTooShort,
    UnsupportedVersion(u8),
    LengthMismatch,
    UnexpectedCounter { expected: u64, got: u64 },
    AuthenticationFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub version: u8,
    pub flags: u8,
    pub counter: u64,
    pub plaintext: Vec<u8>,
}

/// Encrypts `plaintext` into a Silent-Pulse binary frame using the next ratchet key.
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

    let mut frame = Vec::with_capacity(FRAME_OVERHEAD + ciphertext.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&tag);
    Ok(frame)
}

/// Authenticates and decrypts a Silent-Pulse binary frame.
/// Only advances `ratchet` if header validation, counter check, and AEAD verification all succeed.
pub fn open_frame(
    ratchet: &mut SessionRatchet,
    raw_frame: &[u8],
) -> Result<DecodedFrame, FrameError> {
    if raw_frame.len() < FRAME_OVERHEAD {
        return Err(FrameError::FrameTooShort);
    }

    let header = &raw_frame[..FRAME_HEADER_LEN];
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

    let expected_counter = ratchet.counter();
    if counter != expected_counter {
        return Err(FrameError::UnexpectedCounter {
            expected: expected_counter,
            got: counter,
        });
    }

    let ciphertext = &raw_frame[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload_len];
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&raw_frame[FRAME_HEADER_LEN + payload_len..]);

    let mk = ratchet.peek_message_key();
    let plaintext = aead::open(&mk.key, &mk.nonce, header, ciphertext, &tag)
        .map_err(|_| FrameError::AuthenticationFailed)?;

    // Commit ratchet advance ONLY after cryptographic verification succeeds
    ratchet.advance();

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
    fn seal_open_and_tamper_resilience() {
        let alice = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());
        let bob = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());
        let shared = alice.diffie_hellman(&bob.public_bytes()).unwrap();

        let mut tx = SessionRatchet::from_shared_secret(&shared, b"salt", b"sp-frame-test");
        let mut rx = SessionRatchet::from_shared_secret(&shared, b"salt", b"sp-frame-test");

        let frame0 = seal_frame(&mut tx, FLAG_DATA, b"silent-pulse beacon #0").unwrap();
        assert_eq!(frame0.len(), FRAME_OVERHEAD + 22);

        // Tampered header (flags byte) must fail AND must not advance rx ratchet
        let mut tampered = frame0.clone();
        tampered[1] ^= 0xFF;
        assert_eq!(open_frame(&mut rx, &tampered), Err(FrameError::AuthenticationFailed));
        assert_eq!(rx.counter(), 0);

        // Legitimate frame0 still decrypts cleanly
        let decoded0 = open_frame(&mut rx, &frame0).unwrap();
        assert_eq!(decoded0.counter, 0);
        assert_eq!(decoded0.flags, FLAG_DATA);
        assert_eq!(decoded0.plaintext, b"silent-pulse beacon #0");
        assert_eq!(rx.counter(), 1);

        // Replaying frame0 is rejected via counter check
        assert_eq!(
            open_frame(&mut rx, &frame0),
            Err(FrameError::UnexpectedCounter { expected: 1, got: 0 })
        );

        // Second frame uses ratcheted key
        let frame1 = seal_frame(&mut tx, FLAG_CONTROL, b"rekey-ack").unwrap();
        let decoded1 = open_frame(&mut rx, &frame1).unwrap();
        assert_eq!(decoded1.counter, 1);
        assert_eq!(decoded1.flags, FLAG_CONTROL);
        assert_eq!(decoded1.plaintext, b"rekey-ack");
    }
}
