//! Zero-dependency Network DNA JSON parser bridging `core-cpp` -> `core-rust`.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, Clone, PartialEq)]
pub struct DistributionStats {
    pub count: u64,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub stddev: f64,
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistogramBin {
    pub min: u64,
    pub max: u64, // 0 means open-ended upper bound
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkDna {
    pub schema_version: String,
    pub packet_size_bytes: DistributionStats,
    pub inter_arrival_us: DistributionStats,
    pub packet_size_quantiles: Vec<f64>,
    pub inter_arrival_us_quantiles: Vec<f64>,
    pub packet_size_histogram: Vec<HistogramBin>,
    pub inter_arrival_us_histogram: Vec<HistogramBin>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnaParseError {
    Io(String),
    MissingSection(&'static str),
    InvalidNumber(&'static str),
    InvalidSyntax(&'static str),
}

fn find_block<'a>(src: &'a str, key: &str, open: char, close: char) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let start_key = src.find(&needle)?;
    let rest = &src[start_key + needle.len()..];
    let open_idx = rest.find(open)?;
    let bytes = rest.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;

    for (i, &b) in bytes[open_idx..].iter().enumerate() {
        let ch = b as char;
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(&rest[open_idx + 1..open_idx + i]);
            }
        }
    }
    None
}

fn extract_string_field(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = src.find(&needle)?;
    let rest = &src[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let inner = &after_colon[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_number_str<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let idx = src.find(&needle)?;
    let rest = &src[idx + needle.len()..];
    let colon = rest.find(':')?;
    let trimmed = rest[colon + 1..].trim_start();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E'))
        .unwrap_or(trimmed.len());
    if end == 0 {
        None
    } else {
        Some(&trimmed[..end])
    }
}

fn parse_u64(src: &str, key: &'static str) -> Result<u64, DnaParseError> {
    extract_number_str(src, key)
        .ok_or(DnaParseError::MissingSection(key))?
        .parse::<u64>()
        .map_err(|_| DnaParseError::InvalidNumber(key))
}

fn parse_f64(src: &str, key: &'static str) -> Result<f64, DnaParseError> {
    extract_number_str(src, key)
        .ok_or(DnaParseError::MissingSection(key))?
        .parse::<f64>()
        .map_err(|_| DnaParseError::InvalidNumber(key))
}

fn parse_stats(block: &str) -> Result<DistributionStats, DnaParseError> {
    Ok(DistributionStats {
        count: parse_u64(block, "count")?,
        min: parse_f64(block, "min")?,
        max: parse_f64(block, "max")?,
        mean: parse_f64(block, "mean")?,
        stddev: parse_f64(block, "stddev")?,
        p50: parse_f64(block, "p50")?,
        p90: parse_f64(block, "p90")?,
        p99: parse_f64(block, "p99")?,
    })
}

fn parse_histogram(array_block: &str) -> Result<Vec<HistogramBin>, DnaParseError> {
    let mut bins = Vec::new();
    let mut rest = array_block;
    while let Some(open) = rest.find('{') {
        let after_open = &rest[open + 1..];
        let close = after_open
            .find('}')
            .ok_or(DnaParseError::InvalidSyntax("unclosed histogram bin"))?;
        let obj = &after_open[..close];
        bins.push(HistogramBin {
            min: parse_u64(obj, "min")?,
            max: parse_u64(obj, "max")?,
            count: parse_u64(obj, "count")?,
        });
        rest = &after_open[close + 1..];
    }
    Ok(bins)
}

fn parse_number_array(array_block: &str) -> Result<Vec<f64>, DnaParseError> {
    let mut vals = Vec::new();
    for part in array_block.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v = trimmed
            .parse::<f64>()
            .map_err(|_| DnaParseError::InvalidNumber("quantiles"))?;
        vals.push(v);
    }
    Ok(vals)
}

impl NetworkDna {
    /// Parses a Network DNA JSON string exported by `core-cpp` (v1.0 or v2.0).
    pub fn from_json_str(json: &str) -> Result<Self, DnaParseError> {
        let schema_version = extract_string_field(json, "schema_version")
            .ok_or(DnaParseError::MissingSection("schema_version"))?;

        let size_block = find_block(json, "packet_size_bytes", '{', '}')
            .ok_or(DnaParseError::MissingSection("packet_size_bytes"))?;
        let iat_block = find_block(json, "inter_arrival_us", '{', '}')
            .ok_or(DnaParseError::MissingSection("inter_arrival_us"))?;
        let size_hist_block = find_block(json, "packet_size_histogram", '[', ']')
            .ok_or(DnaParseError::MissingSection("packet_size_histogram"))?;
        let iat_hist_block = find_block(json, "inter_arrival_us_histogram", '[', ']')
            .ok_or(DnaParseError::MissingSection("inter_arrival_us_histogram"))?;

        let packet_size_quantiles = match find_block(json, "packet_size_quantiles", '[', ']') {
            Some(b) => parse_number_array(b)?,
            None => Vec::new(),
        };
        let inter_arrival_us_quantiles = match find_block(json, "inter_arrival_us_quantiles", '[', ']') {
            Some(b) => parse_number_array(b)?,
            None => Vec::new(),
        };

        Ok(Self {
            schema_version,
            packet_size_bytes: parse_stats(size_block)?,
            inter_arrival_us: parse_stats(iat_block)?,
            packet_size_quantiles,
            inter_arrival_us_quantiles,
            packet_size_histogram: parse_histogram(size_hist_block)?,
            inter_arrival_us_histogram: parse_histogram(iat_hist_block)?,
        })
    }

    /// Loads and parses a Network DNA JSON file exported by `core-cpp`.
    pub fn from_file(path: &Path) -> Result<Self, DnaParseError> {
        let content = fs::read_to_string(path).map_err(|e| DnaParseError::Io(e.to_string()))?;
        Self::from_json_str(&content)
    }

    /// Reads and parses a Network DNA JSON stream directly from `stdin` (zero disk artifacts).
    pub fn from_stdin() -> Result<Self, DnaParseError> {
        let mut content = String::new();
        io::stdin()
            .read_to_string(&mut content)
            .map_err(|e| DnaParseError::Io(e.to_string()))?;
        Self::from_json_str(&content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_core_cpp_dna_json() {
        let sample = r#"{
  "schema_version": "1.0",
  "summary": { "total_packets": 3 },
  "packet_size_bytes": {
    "count": 3,
    "min": 60.00,
    "max": 294.00,
    "mean": 170.00,
    "stddev": 95.50,
    "p50": 156.00,
    "p90": 266.40,
    "p99": 291.24
  },
  "inter_arrival_us": {
    "count": 2,
    "min": 12000.00,
    "max": 25000.00,
    "mean": 18500.00,
    "stddev": 6500.00,
    "p50": 18500.00,
    "p90": 23700.00,
    "p99": 24870.00
  },
  "packet_size_histogram": [
    {"min": 0, "max": 64, "count": 1},
    {"min": 65, "max": 128, "count": 0},
    {"min": 129, "max": 256, "count": 1},
    {"min": 257, "max": 512, "count": 1}
  ],
  "inter_arrival_us_histogram": [
    {"min": 0, "max": 1000, "count": 0},
    {"min": 10001, "max": 50000, "count": 2}
  ],
  "hosts": []
}"#;
        let dna = NetworkDna::from_json_str(sample).expect("should parse valid core-cpp DNA JSON");
        assert_eq!(dna.schema_version, "1.0");
        assert_eq!(dna.packet_size_bytes.count, 3);
        assert_eq!(dna.packet_size_bytes.min, 60.0);
        assert_eq!(dna.packet_size_histogram.len(), 4);
        assert_eq!(dna.packet_size_histogram[3].count, 1);
        assert_eq!(dna.inter_arrival_us_histogram.len(), 2);
        assert_eq!(dna.inter_arrival_us_histogram[1].min, 10001);
    }
}
