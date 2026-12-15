//! Safe, RAII Rust bindings to the C++20 `silent_pulse_core` passive recon engine.
//!
//! Enables zero-disk-I/O, in-process integration: raw Ethernet frames can be fed
//! directly from Rust into the C++20 `NetworkDnaProfiler` and converted straight
//! into `sp_channel::dna::NetworkDna` in memory.

use core::ffi::{c_char, c_int, CStr};
use std::ptr::NonNull;

use sp_channel::dna::{DnaParseError, NetworkDna};

#[repr(C)]
struct SpProfiler {
    _private: [u8; 0],
}

extern "C" {
    fn sp_profiler_new(max_window_samples: usize) -> *mut SpProfiler;
    fn sp_profiler_free(handle: *mut SpProfiler);
    fn sp_profiler_observe_frame(
        handle: *mut SpProfiler,
        data: *const u8,
        len: usize,
        timestamp_us: u64,
    ) -> c_int;
    fn sp_profiler_export_json(handle: *const SpProfiler) -> *mut c_char;
    fn sp_string_free(ptr: *mut c_char);
}

/// Safe RAII wrapper around the C++20 `silent_pulse::dna::NetworkDnaProfiler`.
pub struct CppDnaProfiler {
    raw: NonNull<SpProfiler>,
}

// SAFETY: `CppDnaProfiler` owns its C++ instance exclusively; it is not `Sync`
// (concurrent shared references are disallowed), only `Send` across threads.
unsafe impl Send for CppDnaProfiler {}

impl CppDnaProfiler {
    /// Creates a new C++ `NetworkDnaProfiler` with the given rolling-window capacity.
    pub fn new(max_window_samples: usize) -> Option<Self> {
        let ptr = unsafe { sp_profiler_new(max_window_samples) };
        NonNull::new(ptr).map(|raw| Self { raw })
    }

    /// Feeds a raw Ethernet frame into the C++20 parser & DNA profiler.
    /// Returns `true` if the frame was valid and recorded.
    pub fn observe_raw_frame(&mut self, frame: &[u8], timestamp_us: u64) -> bool {
        if frame.is_empty() {
            return false;
        }
        let rc = unsafe {
            sp_profiler_observe_frame(
                self.raw.as_ptr(),
                frame.as_ptr(),
                frame.len(),
                timestamp_us,
            )
        };
        rc == 1
    }

    /// Exports the current C++ Network DNA snapshot as a JSON string in memory.
    pub fn to_json(&self) -> Option<String> {
        let ptr = unsafe { sp_profiler_export_json(self.raw.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let json = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { sp_string_free(ptr) };
        Some(json)
    }

    /// Exports and parses the current C++ Network DNA straight into a Rust `NetworkDna`.
    pub fn to_dna(&self) -> Result<NetworkDna, DnaParseError> {
        let json = self
            .to_json()
            .ok_or(DnaParseError::InvalidSyntax("null JSON from C++ FFI"))?;
        NetworkDna::from_json_str(&json)
    }
}

impl Drop for CppDnaProfiler {
    fn drop(&mut self) {
        unsafe { sp_profiler_free(self.raw.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp_channel::mimic::AdaptiveMimic;

    #[test]
    fn in_memory_cpp_to_rust_ffi_bridge() {
        let mut profiler = CppDnaProfiler::new(256).expect("C++ profiler allocation");

        // Handcrafted Ethernet II + IPv4 + Linux TCP SYN (74 bytes)
        let linux_syn: [u8; 74] = [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x08, 0x00,
            0x45, 0x00, 0x00, 0x3c, 0x10, 0x01, 0x40, 0x00,
            0x40, 0x06, 0x00, 0x00,
            0x0a, 0x00, 0x00, 0x0a,
            0x0a, 0x00, 0x00, 0x01,
            0xc3, 0x50, 0x01, 0xbb,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0xa0, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x04, 0x05, 0xb4, 0x04, 0x02,
            0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x03, 0x03, 0x07,
        ];

        // Handcrafted Ethernet II + IPv4 + UDP frame (60 bytes)
        let udp_pkt: [u8; 60] = [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x08, 0x00,
            0x45, 0x00, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00,
            0x80, 0x11, 0x00, 0x00,
            0x0a, 0x00, 0x00, 0x14,
            0x0a, 0x00, 0x00, 0x01,
            0xd0, 0x01, 0x00, 0x35, 0x00, 0x1a, 0x00, 0x00,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
        ];

        assert!(profiler.observe_raw_frame(&linux_syn, 1_000_000));
        assert!(profiler.observe_raw_frame(&udp_pkt, 1_020_000));

        let json = profiler.to_json().expect("C++ JSON export");
        assert!(json.contains("\"os_family\": \"Linux\""));
        assert!(json.contains("\"schema_version\": \"2.0\""));

        let dna = profiler.to_dna().expect("Rust parse of C++ in-memory DNA");
        assert_eq!(dna.packet_size_bytes.count, 2);
        assert_eq!(dna.inter_arrival_us.mean, 20_000.0);
        assert_eq!(dna.packet_size_quantiles.len(), 21);

        // Pass directly into AdaptiveMimic without touching disk
        let mimic = AdaptiveMimic::new(dna);
        let sampled_sz = mimic.sample_packet_size(60);
        assert!((60..=74).contains(&sampled_sz));
    }
}
