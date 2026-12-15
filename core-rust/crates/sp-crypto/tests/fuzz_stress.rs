//! 50,000-iteration mutation/fuzz stress test for `sp-crypto` decoders.
//! Proves zero panics and zero state corruption on arbitrary malformed inputs.

use sp_crypto::fragment::FragmentReassembler;
use sp_crypto::frame;
use sp_crypto::ratchet::SessionRatchet;
use sp_crypto::shaping;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

#[test]
fn fuzz_50k_malformed_frames_and_decoders_never_panic() {
    let mut prng = XorShift64(0xdead_beef_cafe_babe);
    let shared = [0x5au8; 32];
    let mut rx = SessionRatchet::from_shared_secret(&shared, b"fuzz", b"fuzz-ctx");
    let mut reassembler = FragmentReassembler::new();

    let mut buf = vec![0u8; 512];
    for i in 0..50_000usize {
        let len = (prng.next_u64() as usize) % 256;
        prng.fill(&mut buf[..len]);
        let slice = &buf[..len];

        // 1. Frame opener (including RFC 9001 header unmasking & AEAD tag verify)
        let _ = frame::open_frame(&mut rx, slice);

        // 2. Shaped frame unpadding
        let _ = shaping::unpad(slice);

        // 3. Base64URL decoder on arbitrary UTF-8/ASCII
        if let Ok(s) = std::str::from_utf8(slice) {
            let _ = shaping::base64url_decode(s);
        }

        // 4. Fragment reassembler
        let _ = reassembler.insert(slice);

        // Keep reassembler memory bounded during fuzzing
        if i % 5_000 == 0 {
            reassembler = FragmentReassembler::new();
        }
    }

    // Receiver ratchet counter must remain 0 (no forged packet ever mutated state)
    assert_eq!(rx.counter(), 0);
}
