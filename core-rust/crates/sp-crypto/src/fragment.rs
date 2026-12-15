//! Payload fragmentation and out-of-order reassembly for DNA-constrained MTU limits.
//!
//! Fragment header (6 bytes): `[msg_id: u16 BE][frag_idx: u16 BE][total_frags: u16 BE]`

use std::collections::HashMap;

pub const FRAG_HEADER_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentError {
    InvalidChunkSize,
    TooManyFragments,
    MalformedHeader,
}

/// Splits `payload` into chunks of at most `max_chunk_payload` bytes, each prefixed with
/// a 6-byte fragment header.
pub fn split_fragments(
    msg_id: u16,
    payload: &[u8],
    max_chunk_payload: usize,
) -> Result<Vec<Vec<u8>>, FragmentError> {
    if max_chunk_payload == 0 {
        return Err(FragmentError::InvalidChunkSize);
    }

    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk_payload).collect()
    };

    let total_frags = u16::try_from(chunks.len()).map_err(|_| FragmentError::TooManyFragments)?;
    let mut out = Vec::with_capacity(chunks.len());

    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut buf = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
        buf.extend_from_slice(&msg_id.to_be_bytes());
        buf.extend_from_slice(&(idx as u16).to_be_bytes());
        buf.extend_from_slice(&total_frags.to_be_bytes());
        buf.extend_from_slice(chunk);
        out.push(buf);
    }
    Ok(out)
}

struct PartialMessage {
    total_frags: u16,
    received: HashMap<u16, Vec<u8>>,
}

/// Reassembles fragmented payloads even when fragments arrive out of order.
#[derive(Default)]
pub struct FragmentReassembler {
    in_flight: HashMap<u16, PartialMessage>,
}

impl FragmentReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a fragment. Returns `Ok(Some((msg_id, full_payload)))` once all fragments arrive.
    pub fn insert(&mut self, fragment: &[u8]) -> Result<Option<(u16, Vec<u8>)>, FragmentError> {
        if fragment.len() < FRAG_HEADER_LEN {
            return Err(FragmentError::MalformedHeader);
        }
        let msg_id = u16::from_be_bytes([fragment[0], fragment[1]]);
        let frag_idx = u16::from_be_bytes([fragment[2], fragment[3]]);
        let total_frags = u16::from_be_bytes([fragment[4], fragment[5]]);

        if total_frags == 0 || frag_idx >= total_frags {
            return Err(FragmentError::MalformedHeader);
        }

        let entry = self.in_flight.entry(msg_id).or_insert_with(|| PartialMessage {
            total_frags,
            received: HashMap::new(),
        });

        if entry.total_frags != total_frags {
            return Err(FragmentError::MalformedHeader);
        }

        entry
            .received
            .entry(frag_idx)
            .or_insert_with(|| fragment[FRAG_HEADER_LEN..].to_vec());

        if entry.received.len() == total_frags as usize {
            let completed = self.in_flight.remove(&msg_id).unwrap();
            let mut full = Vec::new();
            for i in 0..completed.total_frags {
                full.extend_from_slice(&completed.received[&i]);
            }
            return Ok(Some((msg_id, full)));
        }

        Ok(None)
    }

    /// Returns the list of missing fragment indices for an in-flight `msg_id`
    /// (used for Selective ACK / ARQ retransmission over lossy UDP networks).
    pub fn missing_indices(&self, msg_id: u16) -> Option<Vec<u16>> {
        let entry = self.in_flight.get(&msg_id)?;
        let missing = (0..entry.total_frags)
            .filter(|idx| !entry.received.contains_key(idx))
            .collect();
        Some(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_and_reassembles_out_of_order() {
        let original: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let frags = split_fragments(42, &original, 120).unwrap();
        assert_eq!(frags.len(), 9);

        let mut reassembler = FragmentReassembler::new();
        // Feed in reverse order to test out-of-order reassembly
        for (i, frag) in frags.iter().rev().enumerate() {
            let res = reassembler.insert(frag).unwrap();
            if i + 1 < frags.len() {
                assert!(res.is_none());
            } else {
                let (id, recovered) = res.unwrap();
                assert_eq!(id, 42);
                assert_eq!(recovered, original);
            }
        }
    }

    #[test]
    fn selective_ack_recovers_from_20_percent_packet_loss() {
        let original: Vec<u8> = (0..2400).map(|i| ((i * 17) % 251) as u8).collect();
        let frags = split_fragments(77, &original, 100).unwrap();
        assert_eq!(frags.len(), 24);

        let mut reassembler = FragmentReassembler::new();
        // Simulate 20% packet loss (drop every 5th fragment)
        for (idx, frag) in frags.iter().enumerate() {
            if idx % 5 == 0 {
                continue;
            }
            assert!(reassembler.insert(frag).unwrap().is_none());
        }

        // Receiver computes Selective ACK missing list
        let missing = reassembler.missing_indices(77).unwrap();
        assert_eq!(missing, vec![0, 5, 10, 15, 20]);

        // Sender retransmits ONLY the missing fragments
        let mut recovered = None;
        for idx in missing {
            recovered = reassembler.insert(&frags[idx as usize]).unwrap();
        }
        let (id, data) = recovered.expect("all fragments recovered via SACK");
        assert_eq!(id, 77);
        assert_eq!(data, original);
    }
}
