# Silent-Pulse One-Click End-to-End Demo Pipeline (C++ -> Rust -> Python ML)
$ErrorActionPreference = "Stop"

Write-Host "`n[1/4] Building & testing C++20 passive recon engine (core-cpp)..." -ForegroundColor Cyan
cmake --build core-cpp/build
ctest --test-dir core-cpp/build --output-on-failure
.\core-cpp\build\sp_recon.exe --export-dna core-cpp\build\sample_dna.json

Write-Host "`n[2/4] Testing Rust cryptography & adaptive channel workspace (core-rust)..." -ForegroundColor Cyan
cargo test --manifest-path core-rust/Cargo.toml --workspace

Write-Host "`n[3/4] Running 300-packet signatureless encrypted loopback transfer..." -ForegroundColor Cyan
cargo run --manifest-path core-rust/Cargo.toml --bin sp-channel -- `
  --dna core-cpp/build/sample_dna.json `
  --count 300 --no-sleep --quiet `
  --export-telemetry lab-python/results/silent_pulse_telemetry.csv

Write-Host "`n[4/4] Running multi-model local AI benchmark (IsolationForest, One-Class SVM, Autoencoder)..." -ForegroundColor Cyan
.\lab-python\.venv\Scripts\python.exe lab-python\benchmark.py

Write-Host "`n[DONE] Report & charts updated in lab-python\results\" -ForegroundColor Green
