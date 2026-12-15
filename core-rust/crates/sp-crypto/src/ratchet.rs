//! Forward-Secrecy Symmetric Key Ratchet built on HKDF-SHA256 & HMAC-SHA256.
//!
//! Each call to `next_message_key()` derives a fresh per-message AEAD key + nonce
//! and ratchets the internal chain key forward via a one-way HMAC step, wiping
//! the previous chain key from memory.

use crate::hkdf::{hkdf_expand, hkdf_extract, hmac_sha256, zeroize, SHA256_LEN};

pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;

/// Single-use per-message key material derived from `SessionRatchet`.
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

/// Stateful one-way symmetric ratchet providing per-message forward secrecy.
pub struct SessionRatchet {
    chain_key: [u8; SHA256_LEN],
    counter: u64,
}

impl SessionRatchet {
    /// Initializes a session ratchet from an X25519 shared secret, optional salt,
    /// and a domain-separation `context` label (e.g. `b"silent-pulse-v1-tx"`).
    pub fn from_shared_secret(shared_secret: &[u8; 32], salt: &[u8], context: &[u8]) -> Self {
        let mut prk = hkdf_extract(salt, shared_secret);
        let mut chain_key = [0u8; SHA256_LEN];
        hkdf_expand(&prk, context, &mut chain_key);
        zeroize(&mut prk);
        Self {
            chain_key,
            counter: 0,
        }
    }

    /// Returns the number of message keys already derived.
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Derives the current `MessageKey` without advancing the ratchet state.
    /// Useful on the receiver side so a forged packet cannot desynchronize the ratchet.
    pub fn peek_message_key(&self) -> MessageKey {
        let msg_counter = self.counter;
        let counter_bytes = msg_counter.to_be_bytes();

        let mut key_input = [0u8; 16 + 8];
        key_input[..16].copy_from_slice(b"sp-ratchet-key01");
        key_input[16..].copy_from_slice(&counter_bytes);
        let key = hmac_sha256(&self.chain_key, &key_input);

        let mut nonce_input = [0u8; 16 + 8];
        nonce_input[..16].copy_from_slice(b"sp-ratchet-non01");
        nonce_input[16..].copy_from_slice(&counter_bytes);
        let mut nonce_full = hmac_sha256(&self.chain_key, &nonce_input);
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&nonce_full[..AEAD_NONCE_LEN]);
        zeroize(&mut nonce_full);

        MessageKey {
            counter: msg_counter,
            key,
            nonce,
        }
    }

    /// Advances the chain key via one-way HMAC and zeroizes the previous chain key.
    pub fn advance(&mut self) {
        let next_chain = hmac_sha256(&self.chain_key, b"sp-ratchet-next-chain-v1");
        zeroize(&mut self.chain_key);
        self.chain_key = next_chain;
        self.counter = self.counter.wrapping_add(1);
    }

    /// Advances the ratchet by one step, returning a unique `MessageKey`
    /// and overwriting the old chain key in memory.
    pub fn next_message_key(&mut self) -> MessageKey {
        let mk = self.peek_message_key();
        self.advance();
        mk
    }
}

impl Drop for SessionRatchet {
    fn drop(&mut self) {
        zeroize(&mut self.chain_key);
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

        // Forward secrecy: consecutive keys and nonces must never repeat
        assert_ne!(m0_tx.key, m1_tx.key);
        assert_ne!(m0_tx.nonce, m1_tx.nonce);
    }
}
