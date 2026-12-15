//! From-scratch constant-time X25519 Diffie-Hellman (RFC 7748).
//!
//! Uses 16-limb signed 64-bit representation over GF(2^255 - 19) and a
//! constant-time Montgomery ladder to prevent timing side channels.

use crate::hkdf::zeroize;

pub const KEY_LEN: usize = 32;

/// Basepoint u = 9 on Curve25519.
pub const BASEPOINT: [u8; KEY_LEN] = {
    let mut b = [0u8; KEY_LEN];
    b[0] = 9;
    b
};

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
// a24 = (486662 - 2) / 4 = 121665 = 0x1db41
const FE_A24: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

/// Constant-time conditional swap of field elements `p` and `q` when `swap == 1`.
fn cswap(p: &mut Fe, q: &mut Fe, swap: u8) {
    let mask = -(swap as i64);
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack(n: &[u8; KEY_LEN]) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn pack(n: &Fe) -> [u8; KEY_LEN] {
    let mut t = *n;
    carry(&mut t);
    carry(&mut t);
    carry(&mut t);

    let mut m = FE_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = ((m[15] >> 16) & 1) as u8;
        m[14] &= 0xffff;
        cswap(&mut t, &mut m, 1 - b);
    }

    let mut o = [0u8; KEY_LEN];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn add(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = FE_ZERO;
    o.copy_from_slice(&t[..16]);
    carry(&mut o);
    carry(&mut o);
    o
}

fn sq(a: &Fe) -> Fe {
    mul(a, a)
}

/// Computes `z^(p - 2) mod p` (multiplicative inverse in GF(2^255 - 19)).
fn invert(z: &Fe) -> Fe {
    let mut c = *z;
    for i in (0..=253).rev() {
        c = sq(&c);
        if i != 2 && i != 4 {
            c = mul(&c, z);
        }
    }
    c
}

/// Core X25519 scalar multiplication: `scalar * u_coord` on Curve25519.
pub fn x25519(scalar: &[u8; KEY_LEN], u_coord: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut k = *scalar;
    // RFC 7748 Section 5 scalar clamping
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;

    let x1 = unpack(u_coord);
    let mut x2 = FE_ONE;
    let mut z2 = FE_ZERO;
    let mut x3 = x1;
    let mut z3 = FE_ONE;

    let mut swap: u8 = 0;
    for t in (0..=254).rev() {
        let kt = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= kt;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = kt;

        let a = add(&x2, &z2);
        let aa = sq(&a);
        let b = sub(&x2, &z2);
        let bb = sq(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);

        let sum = add(&da, &cb);
        let diff = sub(&da, &cb);
        x3 = sq(&sum);
        z3 = mul(&x1, &sq(&diff));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &mul(&FE_A24, &e)));
    }

    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);

    let result = pack(&mul(&x2, &invert(&z2)));
    zeroize(&mut k);
    result
}

/// Derives the X25519 public key from a 32-byte private key.
pub fn public_key_from_secret(secret: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    x25519(secret, &BASEPOINT)
}

/// Ephemeral X25519 key pair that securely wipes its secret key on Drop.
pub struct EphemeralKeyPair {
    secret: [u8; KEY_LEN],
    public: [u8; KEY_LEN],
}

impl EphemeralKeyPair {
    pub fn from_secret_bytes(secret: [u8; KEY_LEN]) -> Self {
        let public = public_key_from_secret(&secret);
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; KEY_LEN] {
        self.public
    }

    /// Performs ECDH with `peer_public` and returns `None` if the shared secret is all-zero
    /// (contributory behavior check against low-order points per RFC 7748 Section 6.1).
    pub fn diffie_hellman(&self, peer_public: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
        let shared = x25519(&self.secret, peer_public);
        let mut acc = 0u8;
        for &b in &shared {
            acc |= b;
        }
        if acc == 0 {
            None
        } else {
            Some(shared)
        }
    }
}

impl Drop for EphemeralKeyPair {
    fn drop(&mut self) {
        zeroize(&mut self.secret);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn rfc7748_section_6_1_diffie_hellman() {
        let alice_priv =
            from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv =
            from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");

        let alice = EphemeralKeyPair::from_secret_bytes(alice_priv);
        let bob = EphemeralKeyPair::from_secret_bytes(bob_priv);

        assert_eq!(
            to_hex(&alice.public_bytes()),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            to_hex(&bob.public_bytes()),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared_a = alice.diffie_hellman(&bob.public_bytes()).unwrap();
        let shared_b = bob.diffie_hellman(&alice.public_bytes()).unwrap();
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            to_hex(&shared_a),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn rejects_all_zero_low_order_point() {
        let kp = EphemeralKeyPair::from_secret_bytes([7u8; 32]);
        assert!(kp.diffie_hellman(&[0u8; 32]).is_none());
    }
}
