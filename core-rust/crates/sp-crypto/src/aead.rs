//! From-scratch ChaCha20-Poly1305 AEAD (RFC 8439).
//!
//! Includes constant-time Poly1305 tag verification and automatic zeroization
//! of one-time Poly1305 keys.

use crate::hkdf::zeroize;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    AuthenticationFailed,
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    // "expand 32-byte k"
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;

    for i in 0..8 {
        initial[4 + i] = u32::from_le_bytes([
            key[4 * i],
            key[4 * i + 1],
            key[4 * i + 2],
            key[4 * i + 3],
        ]);
    }

    initial[12] = counter;
    for i in 0..3 {
        initial[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; KEY_LEN], initial_counter: u32, nonce: &[u8; NONCE_LEN], input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut counter = initial_counter;

    for chunk in input.chunks(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (i, &b) in chunk.iter().enumerate() {
            output.push(b ^ block[i]);
        }
        zeroize(&mut block);
        counter = counter.wrapping_add(1);
    }

    output
}

/// Poly1305 authenticator (RFC 8439 Section 2.5) using 26-bit limbs in u64.
struct Poly1305 {
    r: [u64; 5],
    s: [u32; 4],
    h: [u64; 5],
}

impl Poly1305 {
    fn new(otk: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&otk[0..16]);
        // RFC 8439 Section 2.5 clamping
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let t0 = u32::from_le_bytes([r_bytes[0], r_bytes[1], r_bytes[2], r_bytes[3]]) as u64;
        let t1 = u32::from_le_bytes([r_bytes[4], r_bytes[5], r_bytes[6], r_bytes[7]]) as u64;
        let t2 = u32::from_le_bytes([r_bytes[8], r_bytes[9], r_bytes[10], r_bytes[11]]) as u64;
        let t3 = u32::from_le_bytes([r_bytes[12], r_bytes[13], r_bytes[14], r_bytes[15]]) as u64;

        let r = [
            t0 & 0x03ff_ffff,
            ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff,
            ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff,
            ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff,
            t3 >> 8,
        ];

        let s = [
            u32::from_le_bytes([otk[16], otk[17], otk[18], otk[19]]),
            u32::from_le_bytes([otk[20], otk[21], otk[22], otk[23]]),
            u32::from_le_bytes([otk[24], otk[25], otk[26], otk[27]]),
            u32::from_le_bytes([otk[28], otk[29], otk[30], otk[31]]),
        ];

        Self { r, s, h: [0; 5] }
    }

    fn update_block(&mut self, block: &[u8], is_full: bool) {
        let mut buf = [0u8; 17];
        buf[..block.len()].copy_from_slice(block);
        buf[block.len()] = 1; // appends 2^(8 * block.len()) bit

        let t0 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
        let t1 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as u64;
        let t2 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as u64;
        let t3 = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as u64;
        let hibit = if is_full { 1u64 << 24 } else { (buf[16] as u64) << 24 };

        self.h[0] += t0 & 0x03ff_ffff;
        self.h[1] += ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
        self.h[2] += ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
        self.h[3] += ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
        self.h[4] += (t3 >> 8) | hibit;

        let [r0, r1, r2, r3, r4] = self.r;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let [h0, h1, h2, h3, h4] = self.h;
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        self.h[0] = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = d4 & 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;
    }

    fn update_padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            if chunk.len() == 16 {
                self.update_block(chunk, true);
            } else {
                // AEAD pads AAD and ciphertext to 16-byte boundaries with zeros
                let mut padded = [0u8; 16];
                padded[..chunk.len()].copy_from_slice(chunk);
                self.update_block(&padded, true);
            }
        }
    }

    fn finalize(mut self) -> [u8; TAG_LEN] {
        // Full carry chain
        let mut c = self.h[1] >> 26;
        self.h[1] &= 0x03ff_ffff;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= 0x03ff_ffff;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= 0x03ff_ffff;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;

        // Compute h + 5 - 2^130 to conditionally reduce mod (2^130 - 5)
        let mut g = [0u64; 5];
        g[0] = self.h[0] + 5;
        c = g[0] >> 26;
        g[0] &= 0x03ff_ffff;
        g[1] = self.h[1] + c;
        c = g[1] >> 26;
        g[1] &= 0x03ff_ffff;
        g[2] = self.h[2] + c;
        c = g[2] >> 26;
        g[2] &= 0x03ff_ffff;
        g[3] = self.h[3] + c;
        c = g[3] >> 26;
        g[3] &= 0x03ff_ffff;
        g[4] = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

        // Select h if g underflowed (bit 63 set), else g
        let mask = (g[4] >> 63).wrapping_sub(1);
        for i in 0..5 {
            self.h[i] = (self.h[i] & !mask) | (g[i] & mask);
        }

        // Pack 5x26-bit limbs into 4x32-bit words
        let f0 = (self.h[0] | (self.h[1] << 26)) as u32 as u64 + self.s[0] as u64;
        let f1 = ((self.h[1] >> 6) | (self.h[2] << 20)) as u32 as u64 + self.s[1] as u64 + (f0 >> 32);
        let f2 = ((self.h[2] >> 12) | (self.h[3] << 14)) as u32 as u64 + self.s[2] as u64 + (f1 >> 32);
        let f3 = ((self.h[3] >> 18) | (self.h[4] << 8)) as u32 as u64 + self.s[3] as u64 + (f2 >> 32);

        let mut tag = [0u8; TAG_LEN];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn compute_aead_tag(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize(&mut block0);

    let mut poly = Poly1305::new(&otk);
    zeroize(&mut otk);

    poly.update_padded(aad);
    poly.update_padded(ciphertext);

    let mut lengths = [0u8; 16];
    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.update_block(&lengths, true);

    poly.finalize()
}

/// Constant-time equality comparison for 16-byte authentication tags.
fn ct_eq_tag(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// RFC 9001 Section 5.4.4 ChaCha20 Header Protection mask generator.
/// Uses the 16-byte `sample` (e.g. Poly1305 tag) as `[counter:4 LE][nonce:12]`
/// to derive a 12-byte mask for obfuscating cleartext frame headers.
pub fn chacha20_header_mask(hp_key: &[u8; KEY_LEN], sample: &[u8; TAG_LEN]) -> [u8; 12] {
    let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sample[4..16]);

    let mut block = chacha20_block(hp_key, counter, &nonce);
    let mut mask = [0u8; 12];
    mask.copy_from_slice(&block[..12]);
    zeroize(&mut block);
    mask
}

/// Encrypts `plaintext` with ChaCha20-Poly1305 AEAD, authenticating `aad`.
/// Returns `(ciphertext, 16-byte tag)`.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; TAG_LEN]) {
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext);
    let tag = compute_aead_tag(key, nonce, aad, &ciphertext);
    (ciphertext, tag)
}

/// Verifies `tag` in constant time and decrypts `ciphertext` with ChaCha20-Poly1305 AEAD.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Vec<u8>, AeadError> {
    let expected_tag = compute_aead_tag(key, nonce, aad, ciphertext);
    if !ct_eq_tag(&expected_tag, tag) {
        return Err(AeadError::AuthenticationFailed);
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
            0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
            0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let (ct, tag) = seal(&key, &nonce, &aad, plaintext);
        assert_eq!(
            to_hex(&ct),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(to_hex(&tag), "1ae10b594f09e26a7e902ecbd0600691");

        // Decrypt succeeds
        let decrypted = open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(decrypted, plaintext);

        // Tampering with ciphertext or AAD fails authentication
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert_eq!(open(&key, &nonce, &aad, &bad_ct, &tag), Err(AeadError::AuthenticationFailed));

        let mut bad_aad = aad;
        bad_aad[0] ^= 0x01;
        assert_eq!(open(&key, &nonce, &bad_aad, &ct, &tag), Err(AeadError::AuthenticationFailed));
    }
}
