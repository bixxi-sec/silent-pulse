//! Silent-Pulse Adaptive Channel Core (`sp-channel`)
//!
//! Consumes the Network DNA JSON exported by `core-cpp` and drives
//! adaptive timing and size-mimicking encrypted transmission.

pub mod dna;
pub mod mimic;
pub mod transport;

pub fn engine_info() -> String {
    format!("sp-channel v{} ({})", env!("CARGO_PKG_VERSION"), sp_crypto::status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_sp_crypto() {
        let info = engine_info();
        assert!(info.contains("sp-channel"));
        assert!(info.contains("sp-crypto"));
    }
}
