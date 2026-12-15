//! From-scratch Signal Double Ratchet protocol (X25519 + HKDF-SHA256 + ChaCha20-Poly1305).
//!
//! Provides both Forward Secrecy (symmetric chain ratcheting) and Post-Compromise
//! Security (periodic Diffie-Hellman ratcheting on every conversational turn).

use std::collections::BTreeMap;

use crate::aead::{self, AeadError, NONCE_LEN, TAG_LEN};
use crate::hkdf::{hkdf_expand, hkdf_extract, hmac_sha256, zeroize, SHA256_LEN};
use crate::rng;
use crate::x25519::{EphemeralKeyPair, KEY_LEN};

pub const MAX_SKIP: usize = 64;
pub const RATCHET_HEADER_LEN: usize = KEY_LEN + 4 + 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoubleRatchetError {
    RngFailure,
    InvalidPeerKey,
    NotInitializedForSend,
    TooManySkippedMessages,
    AuthenticationFailed,
}

impl From<AeadError> for DoubleRatchetError {
    fn from(_: AeadError) -> Self {
        Self::AuthenticationFailed
    }
}

/// 40-byte Double Ratchet header transmitted alongside each ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatchetHeader {
    pub dh_pub: [u8; KEY_LEN],
    pub prev_chain_len: u32,
    pub msg_num: u32,
}

impl RatchetHeader {
    pub fn to_bytes(&self) -> [u8; RATCHET_HEADER_LEN] {
        let mut out = [0u8; RATCHET_HEADER_LEN];
        out[..KEY_LEN].copy_from_slice(&self.dh_pub);
        out[KEY_LEN..KEY_LEN + 4].copy_from_slice(&self.prev_chain_len.to_be_bytes());
        out[KEY_LEN + 4..].copy_from_slice(&self.msg_num.to_be_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8; RATCHET_HEADER_LEN]) -> Self {
        let mut dh_pub = [0u8; KEY_LEN];
        dh_pub.copy_from_slice(&raw[..KEY_LEN]);
        let prev_chain_len = u32::from_be_bytes([raw[32], raw[33], raw[34], raw[35]]);
        let msg_num = u32::from_be_bytes([raw[36], raw[37], raw[38], raw[39]]);
        Self {
            dh_pub,
            prev_chain_len,
            msg_num,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_LEN],
}

/// KDF_RK(rk, dh_out) -> (new_rk, new_ck)
fn kdf_rk(rk: &[u8; SHA256_LEN], dh_out: &[u8; KEY_LEN]) -> ([u8; SHA256_LEN], [u8; SHA256_LEN]) {
    let mut prk = hkdf_extract(rk, dh_out);
    let mut okm = [0u8; 64];
    hkdf_expand(&prk, b"sp-double-ratchet-rk-v1", &mut okm);
    zeroize(&mut prk);

    let mut new_rk = [0u8; SHA256_LEN];
    let mut new_ck = [0u8; SHA256_LEN];
    new_rk.copy_from_slice(&okm[..32]);
    new_ck.copy_from_slice(&okm[32..]);
    zeroize(&mut okm);
    (new_rk, new_ck)
}

/// KDF_CK(ck) -> (new_ck, msg_key)
fn kdf_ck(ck: &[u8; SHA256_LEN]) -> ([u8; SHA256_LEN], [u8; SHA256_LEN]) {
    let msg_key = hmac_sha256(ck, b"\x01");
    let new_ck = hmac_sha256(ck, b"\x02");
    (new_ck, msg_key)
}

fn derive_nonce(msg_key: &[u8; SHA256_LEN]) -> [u8; NONCE_LEN] {
    let mut full = hmac_sha256(msg_key, b"sp-double-ratchet-nonce-v1");
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&full[..NONCE_LEN]);
    zeroize(&mut full);
    nonce
}

fn build_aad(ad: &[u8], header: &RatchetHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(ad.len() + RATCHET_HEADER_LEN);
    out.extend_from_slice(ad);
    out.extend_from_slice(&header.to_bytes());
    out
}

pub struct DoubleRatchetSession {
    dh_self: EphemeralKeyPair,
    dh_remote: Option<[u8; KEY_LEN]>,
    root_key: [u8; SHA256_LEN],
    send_chain: Option<[u8; SHA256_LEN]>,
    recv_chain: Option<[u8; SHA256_LEN]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: BTreeMap<([u8; KEY_LEN], u32), [u8; SHA256_LEN]>,
}

impl DoubleRatchetSession {
    /// Initializes the initiator (Alice) using a shared secret and Bob's initial ratchet public key.
    pub fn init_initiator(
        shared_secret: [u8; SHA256_LEN],
        remote_ratchet_pub: [u8; KEY_LEN],
    ) -> Result<Self, DoubleRatchetError> {
        let secret = rng::random_32().map_err(|_| DoubleRatchetError::RngFailure)?;
        let dh_self = EphemeralKeyPair::from_secret_bytes(secret);
        let mut dh_out = dh_self
            .diffie_hellman(&remote_ratchet_pub)
            .ok_or(DoubleRatchetError::InvalidPeerKey)?;

        let (root_key, send_chain) = kdf_rk(&shared_secret, &dh_out);
        zeroize(&mut dh_out);

        Ok(Self {
            dh_self,
            dh_remote: Some(remote_ratchet_pub),
            root_key,
            send_chain: Some(send_chain),
            recv_chain: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: BTreeMap::new(),
        })
    }

    /// Initializes the responder (Bob) using the shared secret and Bob's initial ratchet keypair.
    pub fn init_responder(
        shared_secret: [u8; SHA256_LEN],
        initial_ratchet_kp: EphemeralKeyPair,
    ) -> Self {
        Self {
            dh_self: initial_ratchet_kp,
            dh_remote: None,
            root_key: shared_secret,
            send_chain: None,
            recv_chain: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: BTreeMap::new(),
        }
    }

    /// Returns our current DH ratchet public key (useful for tracking DH ratchet epochs).
    pub fn current_dh_pub(&self) -> [u8; KEY_LEN] {
        self.dh_self.public_bytes()
    }

    /// Encrypts `plaintext` using the current sending chain and binds `ad` + header as AAD.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        ad: &[u8],
    ) -> Result<RatchetMessage, DoubleRatchetError> {
        let old_ck = self
            .send_chain
            .ok_or(DoubleRatchetError::NotInitializedForSend)?;
        let (new_ck, mut msg_key) = kdf_ck(&old_ck);
        self.send_chain = Some(new_ck);

        let header = RatchetHeader {
            dh_pub: self.dh_self.public_bytes(),
            prev_chain_len: self.pn,
            msg_num: self.ns,
        };
        self.ns = self.ns.wrapping_add(1);

        let mut nonce = derive_nonce(&msg_key);
        let aad = build_aad(ad, &header);
        let (ciphertext, tag) = aead::seal(&msg_key, &nonce, &aad, plaintext);

        zeroize(&mut msg_key);
        zeroize(&mut nonce);

        Ok(RatchetMessage {
            header,
            ciphertext,
            tag,
        })
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), DoubleRatchetError> {
        if self.nr + (MAX_SKIP as u32) < until {
            return Err(DoubleRatchetError::TooManySkippedMessages);
        }
        if let (Some(mut ck), Some(remote_pub)) = (self.recv_chain, self.dh_remote) {
            while self.nr < until {
                let (next_ck, mk) = kdf_ck(&ck);
                zeroize(&mut ck);
                ck = next_ck;
                self.skipped.insert((remote_pub, self.nr), mk);
                self.nr += 1;

                while self.skipped.len() > MAX_SKIP {
                    if let Some((k, mut old_mk)) = self.skipped.pop_first() {
                        zeroize(&mut old_mk);
                        let _ = k;
                    }
                }
            }
            self.recv_chain = Some(ck);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_pub: [u8; KEY_LEN]) -> Result<(), DoubleRatchetError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dh_remote = Some(remote_pub);

        // 1. Derive new receiving chain from our current DH key + peer's new DH pub
        let mut dh_recv = self
            .dh_self
            .diffie_hellman(&remote_pub)
            .ok_or(DoubleRatchetError::InvalidPeerKey)?;
        let (rk1, recv_ck) = kdf_rk(&self.root_key, &dh_recv);
        zeroize(&mut dh_recv);
        zeroize(&mut self.root_key);
        self.root_key = rk1;
        self.recv_chain = Some(recv_ck);

        // 2. Generate brand-new ephemeral X25519 keypair (Post-Compromise Security!)
        let new_secret = rng::random_32().map_err(|_| DoubleRatchetError::RngFailure)?;
        self.dh_self = EphemeralKeyPair::from_secret_bytes(new_secret);

        // 3. Derive new sending chain from our brand-new DH key + peer's new DH pub
        let mut dh_send = self
            .dh_self
            .diffie_hellman(&remote_pub)
            .ok_or(DoubleRatchetError::InvalidPeerKey)?;
        let (rk2, send_ck) = kdf_rk(&self.root_key, &dh_send);
        zeroize(&mut dh_send);
        zeroize(&mut self.root_key);
        self.root_key = rk2;
        self.send_chain = Some(send_ck);
        Ok(())
    }

    /// Decrypts a `RatchetMessage`, automatically handling DH ratchet turns and
    /// out-of-order skipped messages.
    pub fn decrypt(
        &mut self,
        msg: &RatchetMessage,
        ad: &[u8],
    ) -> Result<Vec<u8>, DoubleRatchetError> {
        let aad = build_aad(ad, &msg.header);

        // 1. Check skipped message key cache first (out-of-order delivery)
        let key_id = (msg.header.dh_pub, msg.header.msg_num);
        if let Some(mut mk) = self.skipped.remove(&key_id) {
            let mut nonce = derive_nonce(&mk);
            let res = aead::open(&mk, &nonce, &aad, &msg.ciphertext, &msg.tag);
            zeroize(&mut mk);
            zeroize(&mut nonce);
            return res.map_err(Into::into);
        }

        // 2. If peer rotated their DH ratchet public key, advance DH ratchet
        if self.dh_remote != Some(msg.header.dh_pub) {
            self.skip_message_keys(msg.header.prev_chain_len)?;
            self.dh_ratchet(msg.header.dh_pub)?;
        }

        // 3. Skip any missing messages in the current receiving chain
        self.skip_message_keys(msg.header.msg_num)?;

        let old_ck = self
            .recv_chain
            .ok_or(DoubleRatchetError::AuthenticationFailed)?;
        let (new_ck, mut msg_key) = kdf_ck(&old_ck);
        let mut nonce = derive_nonce(&msg_key);

        let plaintext = aead::open(&msg_key, &nonce, &aad, &msg.ciphertext, &msg.tag)?;
        zeroize(&mut msg_key);
        zeroize(&mut nonce);

        self.recv_chain = Some(new_ck);
        self.nr += 1;
        Ok(plaintext)
    }
}

impl Drop for DoubleRatchetSession {
    fn drop(&mut self) {
        zeroize(&mut self.root_key);
        if let Some(ref mut ck) = self.send_chain {
            zeroize(ck);
        }
        if let Some(ref mut ck) = self.recv_chain {
            zeroize(ck);
        }
        for (_, mk) in self.skipped.iter_mut() {
            zeroize(mk);
        }
        self.skipped.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_ratchet_bidirectional_and_out_of_order_turns() {
        let shared_secret = rng::random_32().unwrap();
        let bob_init_kp = EphemeralKeyPair::from_secret_bytes(rng::random_32().unwrap());
        let bob_init_pub = bob_init_kp.public_bytes();

        let mut alice = DoubleRatchetSession::init_initiator(shared_secret, bob_init_pub).unwrap();
        let mut bob = DoubleRatchetSession::init_responder(shared_secret, bob_init_kp);
        let ad = b"silent-pulse-dr-session";

        let alice_pub_epoch0 = alice.current_dh_pub();

        // Turn 1: Alice sends 2 messages; deliver them OUT OF ORDER to Bob
        let m1 = alice.encrypt(b"alice-msg-0", ad).unwrap();
        let m2 = alice.encrypt(b"alice-msg-1", ad).unwrap();

        assert_eq!(bob.decrypt(&m2, ad).unwrap(), b"alice-msg-1");
        assert_eq!(bob.decrypt(&m1, ad).unwrap(), b"alice-msg-0");

        // Turn 2: Bob replies (Bob already generated a fresh DH ratchet key on Turn 1!)
        let b1 = bob.encrypt(b"bob-reply-0", ad).unwrap();
        assert_ne!(b1.header.dh_pub, bob_init_pub);
        assert_eq!(alice.decrypt(&b1, ad).unwrap(), b"bob-reply-0");

        // Turn 3: Alice replies (Alice's DH ratchet key rotated -> Post-Compromise Security!)
        let alice_pub_epoch1 = alice.current_dh_pub();
        assert_ne!(alice_pub_epoch0, alice_pub_epoch1);

        let a3 = alice.encrypt(b"alice-epoch1-msg", ad).unwrap();
        assert_eq!(bob.decrypt(&a3, ad).unwrap(), b"alice-epoch1-msg");

        // Tampered ciphertext must fail authentication
        let mut bad = a3.clone();
        bad.ciphertext[0] ^= 0xFF;
        assert_eq!(bob.decrypt(&bad, ad), Err(DoubleRatchetError::AuthenticationFailed));
    }
}
