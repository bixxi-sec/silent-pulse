//! Silent-Pulse Cryptography Core (`sp-crypto`)
//!
//! Built from scratch in pure Rust with zero external crypto dependencies:
//! - Phase 2.2: Ephemeral X25519 (RFC 7748), SHA-256/HKDF-SHA256 (RFC 5869), Forward Secrecy Ratchet
//! - Phase 2.3: ChaCha20-Poly1305 AEAD (RFC 8439) & Binary Framing
//! - Phase 2.4: Entropy & Packet Size Shaping

pub mod aead;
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
