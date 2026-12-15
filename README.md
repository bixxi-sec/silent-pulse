# Silent-Pulse

[![CI](https://github.com/bixxi-sec/silent-pulse/actions/workflows/ci.yml/badge.svg)](https://github.com/bixxi-sec/silent-pulse/actions/workflows/ci.yml)

**Adaptive Zero-Noise Passive Recon & Protocol-Mimicking Covert Channel Engine**

Silent-Pulse is a from-scratch network security and cryptography research platform built in **C++20**, **Rust**, and **Python**. Designed strictly for isolated laboratory evaluation (`127.0.0.1` / internal Docker networks), it measures how well IDS rules (Suricata) and local ML anomaly detectors (Isolation Forest) detect covert channels that mimic a target network's natural statistical rhythm (*Network DNA*).

---

## Architecture Overview

```text
+-----------------------------------+      sample_dna.json      +----------------------------------------+
|  core-cpp (C++20)                 | ------------------------> |  core-rust (Rust)                      |
|  - Zero-copy Eth/IPv4/TCP/UDP     |                           |  - From-scratch X25519 (RFC 7748)      |
|  - Passive TCP SYN OS Fingerprint |                           |  - HKDF-SHA256 + Forward Secrecy       |
|  - TLS ClientHello / JA3 + MD5    |                           |  - ChaCha20-Poly1305 AEAD (RFC 8439)   |
|  - Network DNA Profiler & JSON    |                           |  - Adaptive DNA Mimicry & Loopback UDP |
+-----------------------------------+                           +----------------------------------------+
                                                                                     |
                                                                      silent_pulse_telemetry.csv
                                                                                     v
                                                                +----------------------------------------+
                                                                |  lab-python & docker-lab               |
                                                                |  - Local Isolation Forest ML Detector  |
                                                                |  - KL-Divergence & KS-Test Metrics     |
                                                                |  - Isolated Docker + Suricata IDS Lab  |
                                                                +----------------------------------------+
```

---

## Repository Structure

```text
silent-pulse/
├── PROJECT_PLAN.md              # Architecture & 4-phase roadmap (all completed)
├── core-cpp/                    # C++20 zero-copy packet parsers, OS/JA3 fingerprinter, Network DNA engine
├── core-rust/                   # Pure-Rust zero-dependency crypto (sp-crypto) & adaptive channel (sp-channel)
├── lab-python/                  # Local ML anomaly detection benchmark, charts, and report
└── docker-lab/                  # Strictly isolated Docker Compose network + custom Suricata IDS rules
```

---

## Quick Start (End-to-End Pipeline)

### 1. Build & Test C++ Core (`core-cpp`)
```powershell
cmake -S core-cpp -B core-cpp/build -G Ninja
cmake --build core-cpp/build
ctest --test-dir core-cpp/build --output-on-failure

# Export sample Network DNA JSON
.\core-cpp\build\sp_recon.exe --export-dna core-cpp\build\sample_dna.json
```

### 2. Test & Run Rust Adaptive Channel (`core-rust`)
```powershell
cargo test --manifest-path core-rust/Cargo.toml

# Run 300 real encrypted loopback UDP packets mimicking the C++ Network DNA
cargo run --manifest-path core-rust/Cargo.toml --bin sp-channel -- `
  --dna core-cpp/build/sample_dna.json `
  --count 300 --no-sleep --quiet `
  --export-telemetry lab-python/results/silent_pulse_telemetry.csv
```

### 3. Run Local AI & Statistical Stealth Benchmark (`lab-python`)
```powershell
.\lab-python\.venv\Scripts\python.exe lab-python\benchmark.py
```

---

## Experimental Results (Phase 4 Benchmark)

Evaluated across `300` real encrypted loopback packets against a local `IsolationForest` trained strictly on normal network traffic:

| Traffic Class | Isolation Forest Anomaly Rate | Suricata Fixed-Size Rule | Packet Size KL-Divergence | Inter-Arrival Time KL-Divergence |
| :--- | :---: | :---: | :---: | :---: |
| **Normal Traffic (Held-Out)** | `4.3%` *(False Positive)* | `0.7%` | `0.000` | `0.000` |
| **Naive Covert Beacon (64B / 500ms)** | **`100.0%`** | **`95.3%`** | `14.176` | `18.908` |
| **Silent-Pulse (Adaptive Mimicry)** | **`4.3%`** | **`2.0%`** | **`0.040`** | **`0.094`** |

Full charts and analysis: [lab-python/results/BENCHMARK_REPORT.md](lab-python/results/BENCHMARK_REPORT.md)

---

## Ethical Scope

All components and experiments in this repository are strictly designed for **isolated local laboratory research** (loopback `127.0.0.1` and `internal: true` Docker networks) to evaluate and strengthen defensive IDS and ML anomaly detection systems.
