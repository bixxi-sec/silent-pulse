//! Zero-dependency OS Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).
//!
//! - Windows: `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
//! - Unix: `/dev/urandom`

#[cfg(windows)]
mod imp {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    pub fn fill_random(dest: &mut [u8]) -> Result<(), &'static str> {
        if dest.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(dest.len()).map_err(|_| "buffer too large for BCryptGenRandom")?;
        // SAFETY: `dest` is a valid mutable byte slice of length `len`.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                dest.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err("BCryptGenRandom failed")
        }
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io::Read;

    pub fn fill_random(dest: &mut [u8]) -> Result<(), &'static str> {
        let mut f = File::open("/dev/urandom").map_err(|_| "failed to open /dev/urandom")?;
        f.read_exact(dest)
            .map_err(|_| "failed to read from /dev/urandom")
    }
}

/// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), &'static str> {
    imp::fill_random(dest)
}

/// Generates a random 32-byte array from the OS CSPRNG.
pub fn random_32() -> Result<[u8; 32], &'static str> {
    let mut buf = [0u8; 32];
    fill_random(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_non_zero_random_keys() {
        let a = random_32().expect("OS CSPRNG should succeed");
        let b = random_32().expect("OS CSPRNG should succeed");
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }
}
