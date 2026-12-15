#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RECON="$ROOT/core-cpp/build/sp_recon"
CHAN="$ROOT/core-rust/target/release/sp-channel"
PORT="${SP_PORT:-4443}"
ENCAP="${SP_ENCAP:-tls}"
ROTATE="${SP_ROTATE:-5}"

resolve_dna() {
  if [[ -f "$ROOT/real_dna.json" ]]; then
    echo "$ROOT/real_dna.json"
  else
    if [[ ! -f "$ROOT/core-cpp/build/sample_dna.json" ]]; then
      "$RECON" --export-dna "$ROOT/core-cpp/build/sample_dna.json" >/dev/null
    fi
    echo "$ROOT/core-cpp/build/sample_dna.json"
  fi
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  build)
    if [[ ! -d "$ROOT/core-cpp/build" ]]; then
      cmake -S "$ROOT/core-cpp" -B "$ROOT/core-cpp/build" -G Ninja
    fi
    cmake --build "$ROOT/core-cpp/build"
    "$RECON" --export-dna "$ROOT/core-cpp/build/sample_dna.json"
    cargo build --release --manifest-path "$ROOT/core-rust/Cargo.toml" --bin sp-channel
    echo "[OK] Build complete."
    ;;
  update)
    git -C "$ROOT" pull
    "$0" build
    ;;
  test)
    ctest --test-dir "$ROOT/core-cpp/build" --output-on-failure
    cargo test --manifest-path "$ROOT/core-rust/Cargo.toml" --workspace
    ;;
  listen)
    DNA="$(resolve_dna)"
    exec "$CHAN" --mode listen --bind "0.0.0.0:${PORT}" --dna "$DNA" --encap "$ENCAP" --out-dir "$ROOT/received"
    ;;
  live)
    IFACE="${1:-eth0}"
    PKTS="${2:-300}"
    echo "[Live] Capturing ${PKTS} packets on ${IFACE} via AF_PACKET -> piping directly to listener..."
    sudo "$RECON" --iface "$IFACE" --packets "$PKTS" --timeout 20 --json-only | \
      "$CHAN" --mode listen --bind "0.0.0.0:${PORT}" --dna - --encap "$ENCAP" --out-dir "$ROOT/received"
    ;;
  chat)
    TARGET="${1:?Usage: ./sp.sh chat <TARGET_IP>}"
    DNA="$(resolve_dna)"
    exec "$CHAN" --mode send --target "${TARGET}:${PORT}" --dna "$DNA" --encap "$ENCAP" --rotate-every "$ROTATE"
    ;;
  send)
    TARGET="${1:?Usage: ./sp.sh send <TARGET_IP> <FILE_PATH>}"
    FILE="${2:?Usage: ./sp.sh send <TARGET_IP> <FILE_PATH>}"
    DNA="$(resolve_dna)"
    exec "$CHAN" --mode send --target "${TARGET}:${PORT}" --dna "$DNA" --encap "$ENCAP" --file "$FILE"
    ;;
  dna)
    PCAP="${1:?Usage: ./sp.sh dna <capture.pcap>}"
    exec "$RECON" --pcap "$PCAP" --out "$ROOT/real_dna.json"
    ;;
  *)
    cat <<'EOF'
Silent-Pulse Launcher (Linux / Kali)
  ./sp.sh update                  git pull + rebuild C++ & Rust
  ./sp.sh build                   Build C++ & Rust release binaries
  ./sp.sh test                    Run all C++ & Rust unit tests
  ./sp.sh listen                  Listen on UDP :4443 (TLS encap)
  ./sp.sh live [eth0] [300]       Capture live DNA via AF_PACKET and start listener (zero disk file)
  ./sp.sh chat <IP>               Live encrypted chat with auto flow rotation
  ./sp.sh send <IP> <file>        Send SHA-256 verified encrypted file
  ./sp.sh dna <file.pcap>         Extract real_dna.json from a .pcap capture
EOF
    ;;
esac
