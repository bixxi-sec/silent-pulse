//! Silent-Pulse cryptography core (`sp-crypto`).
//!
//! Pure Rust, zero external crypto dependencies:
//! - X25519 key exchange (RFC 7748)
//! - SHA-256 / HMAC-SHA256 / HKDF-SHA256 (RFC 5869) & symmetric key ratchet
//! - ChaCha20-Poly1305 AEAD (RFC 8439) & authenticated binary framing
//! - Cryptographic padding, Base64URL encoding, and Shannon entropy estimator

pub mod aead;
pub mod double_ratchet;
pub mod fragment;
pub mod frame;
pub mod hkdf;
pub mod ratchet;
pub mod rng;
pub mod shaping;
pub mod x25519;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a brief status string confirming the crypto core is linked.
pub fn status() -> &'static str {
    "sp-crypto initialized (from-scratch Rust core)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_sanity_check() {
        assert_eq!(CRATE_VERSION, "0.1.0");
        assert!(status().contains("sp-crypto"));
    }
}
