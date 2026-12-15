//! Forward-secrecy symmetric key ratchet with 64-bit sliding-window replay protection
//! and bounded out-of-order key caching for unreliable UDP transports.

use std::collections::BTreeMap;

use crate::hkdf::{hkdf_expand, hkdf_extract, hmac_sha256, zeroize, SHA256_LEN};

pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const MAX_SKIP: u64 = 64;

/// Single-use per-message key material derived from `SessionRatchet`.
#[derive(Clone)]
pub struct MessageKey {
    pub counter: u64,
    pub key: [u8; AEAD_KEY_LEN],
    pub nonce: [u8; AEAD_NONCE_LEN],
}

impl Drop for MessageKey {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.nonce);
    }
}

/// WireGuard-style 64-bit sliding window for replay protection over UDP.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    initialized: bool,
    highest_seen: u64,
    bitmap: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    Duplicate,
    TooOld,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether `counter` is eligible without mutating window state.
    pub fn check(&self, counter: u64) -> Result<(), ReplayError> {
        if !self.initialized {
            return Ok(());
        }
        if counter > self.highest_seen {
            return Ok(());
        }
        let diff = self.highest_seen - counter;
        if diff >= 64 {
            return Err(ReplayError::TooOld);
        }
        if (self.bitmap & (1u64 << diff)) != 0 {
            return Err(ReplayError::Duplicate);
        }
        Ok(())
    }

    /// Records `counter` as seen (must be called only after AEAD verification succeeds).
    pub fn accept(&mut self, counter: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seen = counter;
            self.bitmap = 1;
            return;
        }
        if counter > self.highest_seen {
            let shift = counter - self.highest_seen;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seen = counter;
        } else {
            let diff = self.highest_seen - counter;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

fn derive_message_key(chain_key: &[u8; SHA256_LEN], msg_counter: u64) -> MessageKey {
    let counter_bytes = msg_counter.to_be_bytes();

    let mut key_input = [0u8; 16 + 8];
    key_input[..16].copy_from_slice(b"sp-ratchet-key01");
    key_input[16..].copy_from_slice(&counter_bytes);
    let key = hmac_sha256(chain_key, &key_input);

    let mut nonce_input = [0u8; 16 + 8];
    nonce_input[..16].copy_from_slice(b"sp-ratchet-non01");
    nonce_input[16..].copy_from_slice(&counter_bytes);
    let mut nonce_full = hmac_sha256(chain_key, &nonce_input);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&nonce_full[..AEAD_NONCE_LEN]);
    zeroize(&mut nonce_full);

    MessageKey {
        counter: msg_counter,
        key,
        nonce,
    }
}

fn step_chain_key(chain_key: &[u8; SHA256_LEN]) -> [u8; SHA256_LEN] {
    hmac_sha256(chain_key, b"sp-ratchet-next-chain-v1")
}

/// Stateful one-way symmetric ratchet providing per-message forward secrecy
/// and bounded out-of-order key recovery.
pub struct SessionRatchet {
    chain_key: [u8; SHA256_LEN],
    hp_key: [u8; SHA256_LEN],
    counter: u64,
    skipped_keys: BTreeMap<u64, MessageKey>,
    replay_window: ReplayWindow,
}

impl SessionRatchet {
    pub fn from_shared_secret(shared_secret: &[u8; 32], salt: &[u8], context: &[u8]) -> Self {
        let mut prk = hkdf_extract(salt, shared_secret);
        let mut chain_key = [0u8; SHA256_LEN];
        hkdf_expand(&prk, context, &mut chain_key);

        let mut hp_info = Vec::with_capacity(context.len() + 3);
        hp_info.extend_from_slice(context);
        hp_info.extend_from_slice(b"-hp");
        let mut hp_key = [0u8; SHA256_LEN];
        hkdf_expand(&prk, &hp_info, &mut hp_key);

        zeroize(&mut prk);
        Self {
            chain_key,
            hp_key,
            counter: 0,
            skipped_keys: BTreeMap::new(),
            replay_window: ReplayWindow::new(),
        }
    }

    pub fn hp_key(&self) -> &[u8; SHA256_LEN] {
        &self.hp_key
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn check_replay(&self, counter: u64) -> Result<(), ReplayError> {
        self.replay_window.check(counter)
    }

    pub fn peek_message_key(&self) -> MessageKey {
        derive_message_key(&self.chain_key, self.counter)
    }

    pub fn advance(&mut self) {
        let next_chain = step_chain_key(&self.chain_key);
        zeroize(&mut self.chain_key);
        self.chain_key = next_chain;
        self.counter = self.counter.wrapping_add(1);
    }

    pub fn next_message_key(&mut self) -> MessageKey {
        let mk = self.peek_message_key();
        self.advance();
        mk
    }

    /// Derives the `MessageKey` for `target_counter` without mutating ratchet state.
    /// Returns `None` if `target_counter` is already consumed, too old, or exceeds `MAX_SKIP`.
    pub fn peek_key_for_counter(&self, target_counter: u64) -> Option<MessageKey> {
        if self.replay_window.check(target_counter).is_err() {
            return None;
        }
        if target_counter < self.counter {
            return self.skipped_keys.get(&target_counter).cloned();
        }
        let jump = target_counter - self.counter;
        if jump > MAX_SKIP {
            return None;
        }

        let mut tmp_chain = self.chain_key;
        for _ in 0..jump {
            let next = step_chain_key(&tmp_chain);
            zeroize(&mut tmp_chain);
            tmp_chain = next;
        }
        let mk = derive_message_key(&tmp_chain, target_counter);
        zeroize(&mut tmp_chain);
        Some(mk)
    }

    /// Commits acceptance of `target_counter` after AEAD verification succeeds:
    /// caches any skipped keys up to `target_counter`, advances chain key, and updates replay window.
    pub fn commit_counter(&mut self, target_counter: u64) {
        self.replay_window.accept(target_counter);

        if target_counter < self.counter {
            self.skipped_keys.remove(&target_counter);
            return;
        }

        while self.counter < target_counter {
            let skipped = self.next_message_key();
            self.skipped_keys.insert(skipped.counter, skipped);
        }
        // Consume target_counter itself
        self.advance();

        // Keep skipped key cache bounded
        while self.skipped_keys.len() > MAX_SKIP as usize {
            if let Some((&oldest, _)) = self.skipped_keys.first_key_value() {
                self.skipped_keys.remove(&oldest);
            }
        }
    }
}

impl Drop for SessionRatchet {
    fn drop(&mut self) {
        zeroize(&mut self.chain_key);
        zeroize(&mut self.hp_key);
        self.skipped_keys.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::random_32;
    use crate::x25519::EphemeralKeyPair;

    #[test]
    fn ephemeral_handshake_and_synchronized_ratchet() {
        let alice = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());
        let bob = EphemeralKeyPair::from_secret_bytes(random_32().unwrap());

        let shared_alice = alice.diffie_hellman(&bob.public_bytes()).unwrap();
        let shared_bob = bob.diffie_hellman(&alice.public_bytes()).unwrap();
        assert_eq!(shared_alice, shared_bob);

        let salt = b"silent-pulse-lab-session";
        let ctx = b"silent-pulse-v1-a2b";

        let mut tx = SessionRatchet::from_shared_secret(&shared_alice, salt, ctx);
        let mut rx = SessionRatchet::from_shared_secret(&shared_bob, salt, ctx);

        let m0_tx = tx.next_message_key();
        let m0_rx = rx.next_message_key();
        assert_eq!(m0_tx.counter, 0);
        assert_eq!(m0_tx.key, m0_rx.key);
        assert_eq!(m0_tx.nonce, m0_rx.nonce);

        let m1_tx = tx.next_message_key();
        let m1_rx = rx.next_message_key();
        assert_eq!(m1_tx.counter, 1);
        assert_eq!(m1_tx.key, m1_rx.key);
        assert_eq!(m1_tx.nonce, m1_rx.nonce);

        assert_ne!(m0_tx.key, m1_tx.key);
        assert_ne!(m0_tx.nonce, m1_tx.nonce);
    }

    #[test]
    fn out_of_order_and_replay_window() {
        let shared = [0x42u8; 32];
        let mut tx = SessionRatchet::from_shared_secret(&shared, b"s", b"ooo");
        let mut rx = SessionRatchet::from_shared_secret(&shared, b"s", b"ooo");

        let k0 = tx.next_message_key();
        let k1 = tx.next_message_key();
        let k2 = tx.next_message_key();

        // Deliver #2 first, then #0, then #1 (out of order)
        let rx_k2 = rx.peek_key_for_counter(2).unwrap();
        assert_eq!(rx_k2.key, k2.key);
        rx.commit_counter(2);

        let rx_k0 = rx.peek_key_for_counter(0).unwrap();
        assert_eq!(rx_k0.key, k0.key);
        rx.commit_counter(0);

        let rx_k1 = rx.peek_key_for_counter(1).unwrap();
        assert_eq!(rx_k1.key, k1.key);
        rx.commit_counter(1);

        // Replaying any of 0, 1, 2 must now fail
        assert_eq!(rx.check_replay(0), Err(ReplayError::Duplicate));
        assert_eq!(rx.check_replay(1), Err(ReplayError::Duplicate));
        assert_eq!(rx.check_replay(2), Err(ReplayError::Duplicate));
    }
}
