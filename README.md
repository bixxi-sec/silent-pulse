# Silent-Pulse

[![CI](https://github.com/bixxi-sec/silent-pulse/actions/workflows/ci.yml/badge.svg)](https://github.com/bixxi-sec/silent-pulse/actions/workflows/ci.yml)

**Adaptive Zero-Noise Passive Recon & Protocol-Mimicking Covert Channel Engine**

Silent-Pulse is a from-scratch network security and cryptography research platform built in **C++20**, **Rust**, and **Python**. Designed strictly for isolated laboratory evaluation (`127.0.0.1` / internal Docker networks), it measures how well IDS rules (Suricata) and local ML anomaly detectors (Isolation Forest) detect covert channels that mimic a target network's natural statistical rhythm (*Network DNA*).

---

## Architecture Overview

```text
+-----------------------------------+      sample_dna.json      +----------------------------------------+
|  core-cpp (C++20)                 | ------------------------> |  core-rust (Rust)                      |
|  - Zero-copy Eth/IPv4/TCP/UDP     |                           |  - Signatureless X25519 (RFC 7748)     |
|  - Zero-dep .pcap File Reader     |                           |  - HKDF-SHA256 + 64-bit Replay Window  |
|  - Passive TCP SYN OS Fingerprint |                           |  - ChaCha20-Poly1305 AEAD (RFC 8439)   |
|  - TLS ClientHello / JA3 + MD5    |                           |  - Chaff, Fragmentation, Markov Mimic  |
|  - Network DNA Profiler & JSON    |                           |  - Isolated Loopback UDP Transport     |
+-----------------------------------+                           +----------------------------------------+
                                                                                     |
                                                                      silent_pulse_telemetry.csv
                                                                                     v
                                                                +----------------------------------------+
                                                                |  lab-python & docker-lab               |
                                                                |  - IsolationForest, OneClassSVM, MLP AE|
                                                                |  - ROC-AUC, KL-Divergence & KS-Test    |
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

## Quick Start (Short Launchers)

Use the built-in short launchers on **Windows (`.\sp.ps1`)** or **Linux / Kali (`./sp.sh`)**:

```powershell
# Windows PowerShell
.\sp.ps1 build                     # Build C++ & Rust release binaries
.\sp.ps1 test                      # Run all C++ & Rust tests
.\sp.ps1 demo                      # Full C++ -> Rust -> Python ML benchmark
.\sp.ps1 listen                    # Listen on UDP :4443 (TLS encap)
.\sp.ps1 chat 192.168.1.142        # Interactive encrypted chat with flow rotation
.\sp.ps1 send 192.168.1.142 README.md  # SHA-256 verified encrypted file transfer
```

```bash
# Linux / Kali
./sp.sh update                     # git pull + rebuild C++ & Rust
./sp.sh live eth0 300              # Live AF_PACKET DNA capture -> pipe straight to listener
./sp.sh listen                     # Listen on UDP :4443 (TLS encap)
./sp.sh chat 192.168.1.181         # Interactive encrypted chat
./sp.sh send 192.168.1.181 README.md
```

Or run each component manually:

### 1. Build & Test C++ Core (`core-cpp`)
```powershell
cmake -S core-cpp -B core-cpp/build -G Ninja
cmake --build core-cpp/build
ctest --test-dir core-cpp/build --output-on-failure

# Export sample Network DNA JSON (or parse a real Wireshark capture via --pcap)
.\core-cpp\build\sp_recon.exe --export-dna core-cpp\build\sample_dna.json
.\core-cpp\build\sp_recon.exe --pcap capture.pcap --out dna.json
```

### 2. Test & Run Rust Adaptive Channel (`core-rust`)
```powershell
cargo test --manifest-path core-rust/Cargo.toml --workspace
cargo build --release --manifest-path core-rust/Cargo.toml --bin sp-channel
```

**Live Two-Node Mode (Host ↔ Local VM or Two Terminals):**
```powershell
# Machine A (Listener):
.\core-rust\target\release\sp-channel.exe --mode listen --bind 0.0.0.0:4443 --dna sample_dna.json --out-dir received

# Machine B (Interactive encrypted chat, or add --file <path> for SHA-256 verified file transfer):
.\core-rust\target\release\sp-channel.exe --mode send --target <LISTENER_IP>:4443 --dna sample_dna.json
.\core-rust\target\release\sp-channel.exe --mode send --target <LISTENER_IP>:4443 --dna sample_dna.json --file secret_test.txt
```

### 3. Run Multi-Model Local AI & Statistical Stealth Benchmark (`lab-python`)
```powershell
.\lab-python\.venv\Scripts\python.exe lab-python\benchmark.py
```

---

## Experimental Results (Multi-Model Benchmark)

Evaluated across `300` encrypted loopback packets against three independent local ML anomaly detectors trained strictly on normal network traffic:

| Defense Model | Normal Traffic (FP) | Naive Covert (64B / 500ms) | Silent-Pulse (Markov Adaptive) | ROC-AUC (Naive) | ROC-AUC (Silent-Pulse) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `4.3%` | **`100.0%`** | **`5.0%`** | `0.976` | **`0.506`** |
| **One-Class SVM (RBF)** | `5.0%` | **`100.0%`** | **`5.3%`** | `1.000` | **`0.477`** |
| **MLP Autoencoder** | `4.3%` | **`100.0%`** | **`3.0%`** | `1.000` | **`0.490`** |

Full charts, KL-Divergence, KS-Test, and analysis: [lab-python/results/BENCHMARK_REPORT.md](lab-python/results/BENCHMARK_REPORT.md) and [lab-python/results/FLOW_BENCHMARK_REPORT.md](lab-python/results/FLOW_BENCHMARK_REPORT.md).

---

## Performance & Stress Benchmarks (Release Build)

| Component | Metric | Measured Result |
| :--- | :--- | :---: |
| **C++20 Zero-Copy L2→L4 Parser** (`sp_cpp_bench`) | 74B frame throughput | **`15.72 Mpps` (`9.31 Gbps`)** |
| **C++20 Parse + OS Fingerprint + DNA Observe** | Full pipeline throughput | **`1.08 Mpps` (`1,084 kpps`)** |
| **Rust Pure ChaCha20-Poly1305 AEAD** (`sp_bench`) | 1 KB block throughput | **`270.08 MB/s`** |
| **Rust RFC 9001 Header-Protected Frame** | Seal + Open roundtrip | **`126,374 frames/sec` (`7.9 µs`)** |
| **Rust Constant-Time X25519** | KeyGen + ECDH | **`596.8 µs/op` (`1,676/sec`)** |
| **Rust Signal Double Ratchet** | Full DH ratchet turn | **`923.0 µs/turn`** |
| **Mutation / Fuzz Stress Suite** (C++ + Rust) | 100,000 malformed packets | **`0 crashes / 0 panics`** |

---

## Ethical Scope

All components and experiments in this repository are strictly designed for **isolated local laboratory research** (loopback `127.0.0.1` and `internal: true` Docker networks) to evaluate and strengthen defensive IDS and ML anomaly detection systems.
