//! Entropy analysis, cryptographic size shaping (padding), and traffic-safe encoding.

use crate::frame::{self, FrameError, FLAG_CHAFF, FLAG_SHAPED, FRAME_OVERHEAD};
use crate::ratchet::SessionRatchet;
use crate::rng;

pub const SHAPE_LEN_PREFIX: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingError {
    PayloadTooLarge,
    TargetSizeTooSmall { min_required: usize, got: usize },
    RngFailure,
    InvalidPaddedPayload,
    InvalidBase64,
    Frame(FrameError),
}

impl From<FrameError> for ShapingError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`).
///
/// Typical reference values:
/// - Uniform encrypted binary: ~7.8 - 8.0 bits/byte
/// - Base64URL traffic-safe text: <= 6.0 bits/byte
/// - Plain English / JSON: ~4.5 - 5.5 bits/byte
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Pads `plaintext` to exact `target_inner_len` bytes using `[len:2 BE][plaintext][random_pad]`.
pub fn pad_to_size(plaintext: &[u8], target_inner_len: usize) -> Result<Vec<u8>, ShapingError> {
    let real_len = u16::try_from(plaintext.len()).map_err(|_| ShapingError::PayloadTooLarge)?;
    let min_required = SHAPE_LEN_PREFIX + plaintext.len();
    if target_inner_len < min_required {
        return Err(ShapingError::TargetSizeTooSmall {
            min_required,
            got: target_inner_len,
        });
    }

    let mut out = vec![0u8; target_inner_len];
    out[0..2].copy_from_slice(&real_len.to_be_bytes());
    out[2..2 + plaintext.len()].copy_from_slice(plaintext);

    let pad_start = 2 + plaintext.len();
    if pad_start < target_inner_len {
        rng::fill_random(&mut out[pad_start..]).map_err(|_| ShapingError::RngFailure)?;
    }
    Ok(out)
}

/// Removes padding produced by `pad_to_size` and returns the original plaintext.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, ShapingError> {
    if padded.len() < SHAPE_LEN_PREFIX {
        return Err(ShapingError::InvalidPaddedPayload);
    }
    let real_len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if SHAPE_LEN_PREFIX + real_len > padded.len() {
        return Err(ShapingError::InvalidPaddedPayload);
    }
    Ok(padded[SHAPE_LEN_PREFIX..SHAPE_LEN_PREFIX + real_len].to_vec())
}

/// Pads and encrypts `plaintext` with custom `flags` so the outer binary frame is
/// `target_frame_size` bytes long.
pub fn seal_shaped_frame_with_flags(
    ratchet: &mut SessionRatchet,
    flags: u8,
    plaintext: &[u8],
    target_frame_size: usize,
) -> Result<Vec<u8>, ShapingError> {
    let min_frame = FRAME_OVERHEAD + SHAPE_LEN_PREFIX + plaintext.len();
    if target_frame_size < min_frame {
        return Err(ShapingError::TargetSizeTooSmall {
            min_required: min_frame,
            got: target_frame_size,
        });
    }
    let target_inner = target_frame_size - FRAME_OVERHEAD;
    let padded = pad_to_size(plaintext, target_inner)?;
    let frame = frame::seal_frame(ratchet, flags, &padded)?;
    Ok(frame)
}

/// Pads and encrypts `plaintext` so the resulting outer binary frame is EXACTLY
/// `target_frame_size` bytes long (matching a sampled Network DNA packet size).
pub fn seal_shaped_frame(
    ratchet: &mut SessionRatchet,
    plaintext: &[u8],
    target_frame_size: usize,
) -> Result<Vec<u8>, ShapingError> {
    seal_shaped_frame_with_flags(ratchet, FLAG_SHAPED, plaintext, target_frame_size)
}

/// Generates an indistinguishable encrypted chaff (cover-traffic) frame of `target_frame_size` bytes.
pub fn seal_chaff_frame(
    ratchet: &mut SessionRatchet,
    target_frame_size: usize,
) -> Result<Vec<u8>, ShapingError> {
    seal_shaped_frame_with_flags(ratchet, FLAG_SHAPED | FLAG_CHAFF, &[], target_frame_size)
}

/// Decrypts a shaped Silent-Pulse frame, returning `(flags, plaintext)`.
pub fn open_shaped_frame_with_flags(
    ratchet: &mut SessionRatchet,
    raw_frame: &[u8],
) -> Result<(u8, Vec<u8>), ShapingError> {
    let decoded = frame::open_frame(ratchet, raw_frame)?;
    let plain = unpad(&decoded.plaintext)?;
    Ok((decoded.flags, plain))
}

/// Decrypts a shaped Silent-Pulse frame and strips its padding.
pub fn open_shaped_frame(
    ratchet: &mut SessionRatchet,
    raw_frame: &[u8],
) -> Result<Vec<u8>, ShapingError> {
    let (_, plain) = open_shaped_frame_with_flags(ratchet, raw_frame)?;
    Ok(plain)
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// From-scratch RFC 4648 Base64URL encoding (unpadded) for text-protocol mimicry
/// (e.g., HTTP headers, cookies, JSON tokens, DNS-safe labels).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4 + 2) / 3);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64URL_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64URL_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHABET[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn b64url_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// From-scratch RFC 4648 Base64URL decoding (unpadded).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, ShapingError> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(ShapingError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = b64url_val(chunk[0]).ok_or(ShapingError::InvalidBase64)?;
        let v1 = b64url_val(chunk[1]).ok_or(ShapingError::InvalidBase64)?;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);

        if chunk.len() > 2 {
            let v2 = b64url_val(chunk[2]).ok_or(ShapingError::InvalidBase64)?;
            out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as u8);

            if chunk.len() > 3 {
                let v3 = b64url_val(chunk[3]).ok_or(ShapingError::InvalidBase64)?;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x25519::EphemeralKeyPair;

    #[test]
    fn shaped_frame_matches_exact_target_size() {
        let alice = EphemeralKeyPair::from_secret_bytes(rng::random_32().unwrap());
        let bob = EphemeralKeyPair::from_secret_bytes(rng::random_32().unwrap());
        let shared = alice.diffie_hellman(&bob.public_bytes()).unwrap();

        let mut tx = SessionRatchet::from_shared_secret(&shared, b"s", b"shape-test");
        let mut rx = SessionRatchet::from_shared_secret(&shared, b"s", b"shape-test");

        let msg = b"cmd:ping";
        // Shape an 8-byte message into an exact 256-byte encrypted frame
        let frame = seal_shaped_frame(&mut tx, msg, 256).unwrap();
        assert_eq!(frame.len(), 256);

        let recovered = open_shaped_frame(&mut rx, &frame).unwrap();
        assert_eq!(recovered, msg);
    }

    #[test]
    fn base64url_roundtrip_and_entropy_reduction() {
        let mut raw_random = [0u8; 512];
        rng::fill_random(&mut raw_random).unwrap();

        let raw_entropy = shannon_entropy(&raw_random);
        let encoded = base64url_encode(&raw_random);
        let encoded_entropy = shannon_entropy(encoded.as_bytes());

        // Raw encrypted/random bytes have high entropy (~7.5+ bits/byte for 512B),
        // while Base64URL caps entropy at log2(64) = 6.0 bits/byte.
        assert!(raw_entropy > 7.0, "expected high raw entropy, got {raw_entropy}");
        assert!(encoded_entropy <= 6.01, "expected <= 6.0 entropy, got {encoded_entropy}");

        let decoded = base64url_decode(&encoded).unwrap();
        assert_eq!(decoded, raw_random);
    }

    #[test]
    fn base64url_handles_edge_lengths() {
        for len in 0..=16 {
            let input: Vec<u8> = (0..len as u8).collect();
            let enc = base64url_encode(&input);
            let dec = base64url_decode(&enc).unwrap();
            assert_eq!(dec, input);
        }
    }
}
