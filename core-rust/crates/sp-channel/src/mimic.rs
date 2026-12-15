//! Adaptive Protocol Mimicry Sampler (`AdaptiveMimic`).
//!
//! Samples target packet sizes and inter-arrival delays from the Network DNA
//! histograms learned by `core-cpp`, augmented with a lightweight 2-state
//! Markov burst model (`Burst` <-> `Idle`) to mimic natural packet clustering.

use std::cell::Cell;
use std::time::Duration;

use sp_crypto::rng;

use crate::dna::{HistogramBin, NetworkDna};

const MAX_UDP_SAFE_FRAME: usize = 1400;

fn rand_u64() -> u64 {
    let mut buf = [0u8; 8];
    rng::fill_random(&mut buf).expect("OS CSPRNG should not fail");
    u64::from_le_bytes(buf)
}

fn rand_range_inclusive(lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let span = hi - lo + 1;
    lo + (rand_u64() % span)
}

fn rand_unit_f64() -> f64 {
    // 53-bit uniform double in [0.0, 1.0)
    ((rand_u64() >> 11) as f64) / ((1u64 << 53) as f64)
}

/// Inverse-CDF sampling over a sorted empirical quantile curve (`q0..q100`).
/// Restricts sampling to quantile intervals whose upper endpoint is `>= min_value`.
fn sample_empirical_cdf(quantiles: &[f64], min_value: f64) -> Option<u64> {
    if quantiles.len() < 2 {
        return None;
    }
    let segments = quantiles.len() - 1;
    let eligible: Vec<usize> = (0..segments)
        .filter(|&i| quantiles[i + 1] >= min_value)
        .collect();
    if eligible.is_empty() {
        return None;
    }
    let seg_idx = eligible[(rand_u64() as usize) % eligible.len()];
    let lo = quantiles[seg_idx].max(min_value);
    let hi = quantiles[seg_idx + 1].max(lo);
    let val = lo + rand_unit_f64() * (hi - lo);
    Some(val.round().max(min_value) as u64)
}

fn sample_histogram(bins: &[HistogramBin], min_value: u64, default_open_hi: u64) -> Option<u64> {
    let eligible: Vec<&HistogramBin> = bins
        .iter()
        .filter(|b| b.count > 0 && (b.max == 0 || b.max >= min_value))
        .collect();

    let total_weight: u64 = eligible.iter().map(|b| b.count).sum();
    if total_weight == 0 {
        return None;
    }

    let mut pick = rand_u64() % total_weight;
    for bin in eligible {
        if pick < bin.count {
            let lo = bin.min.max(min_value);
            let hi = if bin.max == 0 {
                lo.max(default_open_hi)
            } else {
                bin.max.max(lo)
            };
            return Some(rand_range_inclusive(lo, hi));
        }
        pick -= bin.count;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurstState {
    Burst,
    Idle,
}

/// Drives dynamic packet size and inter-arrival timing decisions from a `NetworkDna`.
#[derive(Debug, Clone)]
pub struct AdaptiveMimic {
    dna: NetworkDna,
    state: Cell<BurstState>,
}

impl AdaptiveMimic {
    pub fn new(dna: NetworkDna) -> Self {
        Self {
            dna,
            state: Cell::new(BurstState::Burst),
        }
    }

    pub fn dna(&self) -> &NetworkDna {
        &self.dna
    }

    /// Transitions the 2-state Markov burst model:
    /// - From Burst: 70% stay Burst, 30% transition to Idle
    /// - From Idle:  60% return to Burst, 40% stay Idle
    fn step_markov_state(&self) -> BurstState {
        let r = rand_u64() % 100;
        let next = match self.state.get() {
            BurstState::Burst => {
                if r < 70 { BurstState::Burst } else { BurstState::Idle }
            }
            BurstState::Idle => {
                if r < 60 { BurstState::Burst } else { BurstState::Idle }
            }
        };
        self.state.set(next);
        next
    }

    /// Samples a target outer frame size (in bytes) matching the observed Network DNA
    /// (prefers 21-point empirical CDF inverse sampling when present, else histogram).
    pub fn sample_packet_size(&self, min_required: usize) -> usize {
        let min_u64 = min_required as u64;
        let sampled = sample_empirical_cdf(&self.dna.packet_size_quantiles, min_required as f64)
            .or_else(|| sample_histogram(&self.dna.packet_size_histogram, min_u64, 1400))
            .unwrap_or_else(|| {
                let fallback = self.dna.packet_size_bytes.p50.round() as u64;
                fallback.max(min_u64)
            });

        (sampled as usize).clamp(min_required, MAX_UDP_SAFE_FRAME.max(min_required))
    }

    /// Samples a target inter-arrival delay matching the observed Network DNA
    /// (empirical CDF + gentle 2-state Markov burst clustering).
    pub fn sample_inter_arrival(&self) -> Duration {
        let fallback_us = self.dna.inter_arrival_us.p50.max(1000.0) as u64;
        let base_us = sample_empirical_cdf(&self.dna.inter_arrival_us_quantiles, 0.0)
            .or_else(|| {
                sample_histogram(
                    &self.dna.inter_arrival_us_histogram,
                    0,
                    fallback_us.max(1_500_000),
                )
            })
            .unwrap_or(fallback_us);

        let (min_bound, max_bound) = if self.dna.inter_arrival_us_quantiles.len() >= 2 {
            let lo = self.dna.inter_arrival_us_quantiles.first().copied().unwrap_or(0.0).max(0.0) as u64;
            let hi = self.dna.inter_arrival_us_quantiles.last().copied().unwrap_or(fallback_us as f64).max(lo as f64) as u64;
            (lo, hi)
        } else {
            let lo = self.dna.inter_arrival_us_histogram
                .iter()
                .filter(|b| b.count > 0)
                .map(|b| b.min)
                .min()
                .unwrap_or(0);
            let hi = self.dna.inter_arrival_us_histogram
                .iter()
                .filter(|b| b.count > 0)
                .map(|b| if b.max == 0 { fallback_us.max(1_500_000) } else { b.max })
                .max()
                .unwrap_or(fallback_us.max(1_500_000));
            (lo, hi)
        };

        let modulated = match self.step_markov_state() {
            BurstState::Burst => (base_us * 94) / 100,
            BurstState::Idle => (base_us * 106) / 100,
        };
        let clamped = modulated.clamp(min_bound, max_bound.max(min_bound));
        Duration::from_micros(clamped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dna() -> NetworkDna {
        let json = r#"{
  "schema_version": "1.0",
  "packet_size_bytes": {
    "count": 6, "min": 194.0, "max": 566.0, "mean": 330.0,
    "stddev": 120.0, "p50": 294.0, "p90": 500.0, "p99": 560.0
  },
  "inter_arrival_us": {
    "count": 5, "min": 12000.0, "max": 30000.0, "mean": 20000.0,
    "stddev": 6000.0, "p50": 18000.0, "p90": 28000.0, "p99": 29800.0
  },
  "packet_size_histogram": [
    {"min": 129, "max": 256, "count": 3},
    {"min": 257, "max": 512, "count": 2},
    {"min": 513, "max": 1024, "count": 1}
  ],
  "inter_arrival_us_histogram": [
    {"min": 10001, "max": 50000, "count": 5}
  ]
}"#;
        NetworkDna::from_json_str(json).unwrap()
    }

    #[test]
    fn samples_within_dna_histogram_bounds() {
        let mimic = AdaptiveMimic::new(sample_dna());
        for _ in 0..50 {
            let sz = mimic.sample_packet_size(40);
            assert!((129..=1024).contains(&sz), "unexpected sampled size: {sz}");

            let delay = mimic.sample_inter_arrival();
            let us = delay.as_micros();
            assert!((10_001..=50_000).contains(&us), "unexpected sampled delay: {us}us");
        }
    }
}
