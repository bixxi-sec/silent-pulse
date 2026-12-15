"""
Silent-Pulse Phase 4: Local AI Anomaly Detection & Statistical Stealth Benchmark

Evaluates three traffic classes using only local, zero-cost open-source tools:
1. Normal Network Traffic (drawn from the C++ `core-cpp` Network DNA profile)
2. Naive Covert Channel (classic fixed-size ~64B, periodic ~500ms beacon)
3. Silent-Pulse Adaptive Channel (real loopback encrypted telemetry from Rust `sp-channel`)

Outputs:
- lab-python/results/distribution_comparison.png
- lab-python/results/stealth_benchmark.png
- lab-python/results/BENCHMARK_REPORT.md
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import entropy as kl_divergence
from scipy.stats import ks_2samp
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
DNA_JSON = ROOT / "core-cpp" / "build" / "sample_dna.json"
TELEMETRY_CSV = ROOT / "lab-python" / "results" / "silent_pulse_telemetry.csv"
RESULTS_DIR = ROOT / "lab-python" / "results"


def sample_from_histogram(
    bins: list[dict], n: int, rng: np.random.Generator, default_open_hi: int
) -> np.ndarray:
    eligible = [b for b in bins if b["count"] > 0]
    weights = np.array([b["count"] for b in eligible], dtype=np.float64)
    probs = weights / weights.sum()
    chosen_idx = rng.choice(len(eligible), size=n, p=probs)

    samples = np.empty(n, dtype=np.float64)
    for i, idx in enumerate(chosen_idx):
        b = eligible[idx]
        lo = float(b["min"])
        hi = float(b["max"] if b["max"] > 0 else max(lo + 1.0, float(default_open_hi)))
        samples[i] = rng.uniform(lo, hi)
    return samples


def load_silent_pulse_telemetry(csv_path: Path) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    sizes, iats, entropies = [], [], []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sizes.append(float(row["packet_size_bytes"]))
            iats.append(float(row["inter_arrival_us"]))
            entropies.append(float(row["shannon_entropy"]))
    return np.array(sizes), np.array(iats), np.array(entropies)


def compute_kl(p_samples: np.ndarray, q_samples: np.ndarray, num_bins: int = 20) -> float:
    lo = min(float(p_samples.min()), float(q_samples.min()))
    hi = max(float(p_samples.max()), float(q_samples.max()))
    if hi <= lo:
        hi = lo + 1.0
    edges = np.linspace(lo, hi, num_bins + 1)
    p_hist, _ = np.histogram(p_samples, bins=edges)
    q_hist, _ = np.histogram(q_samples, bins=edges)
    # Laplace smoothing to avoid log(0)
    p_prob = (p_hist + 1e-6) / (p_hist.sum() + num_bins * 1e-6)
    q_prob = (q_hist + 1e-6) / (q_hist.sum() + num_bins * 1e-6)
    return float(kl_divergence(p_prob, q_prob))


def simulated_suricata_alert_rate(sizes: np.ndarray) -> float:
    """Matches docker-lab/suricata/local.rules SID 9000001 (dsize: 60<>68)."""
    hits = np.sum((sizes >= 60.0) & (sizes <= 68.0))
    return float(hits) / len(sizes) * 100.0


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    if not DNA_JSON.exists():
        raise FileNotFoundError(f"Missing C++ Network DNA JSON: {DNA_JSON}")
    if not TELEMETRY_CSV.exists():
        raise FileNotFoundError(f"Missing Rust Silent-Pulse telemetry CSV: {TELEMETRY_CSV}")

    with DNA_JSON.open("r", encoding="utf-8") as f:
        dna = json.load(f)

    sp_sizes, sp_iats, sp_entropies = load_silent_pulse_telemetry(TELEMETRY_CSV)
    n_eval = len(sp_sizes)

    rng = np.random.default_rng(42)

    # 1. Normal traffic baseline (training & held-out evaluation) from C++ Network DNA
    norm_train_sz = sample_from_histogram(dna["packet_size_histogram"], 1000, rng, 1400)
    norm_train_iat = sample_from_histogram(dna["inter_arrival_us_histogram"], 1000, rng, 1_500_000)

    norm_test_sz = sample_from_histogram(dna["packet_size_histogram"], n_eval, rng, 1400)
    norm_test_iat = sample_from_histogram(dna["inter_arrival_us_histogram"], n_eval, rng, 1_500_000)

    # 2. Naive unshaped covert channel (fixed ~64B beacon every ~500ms)
    naive_sz = rng.normal(loc=64.0, scale=2.0, size=n_eval).clip(58.0, 70.0)
    naive_iat = rng.normal(loc=500_000.0, scale=10_000.0, size=n_eval).clip(450_000.0, 550_000.0)

    # 3. Train local Isolation Forest anomaly detector strictly on Normal Traffic
    X_train = np.column_stack([norm_train_sz, norm_train_iat])
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)

    model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
    model.fit(X_train_scaled)

    def anomaly_rate(sizes: np.ndarray, iats: np.ndarray) -> float:
        X = scaler.transform(np.column_stack([sizes, iats]))
        preds = model.predict(X)  # -1 = anomaly, 1 = normal
        return float(np.mean(preds == -1) * 100.0)

    norm_ml = anomaly_rate(norm_test_sz, norm_test_iat)
    naive_ml = anomaly_rate(naive_sz, naive_iat)
    sp_ml = anomaly_rate(sp_sizes, sp_iats)

    # Static Suricata rule alert rate simulation
    norm_ids = simulated_suricata_alert_rate(norm_test_sz)
    naive_ids = simulated_suricata_alert_rate(naive_sz)
    sp_ids = simulated_suricata_alert_rate(sp_sizes)

    # Statistical similarity metrics (KL-Divergence & KS-Test vs Normal Test)
    kl_sz_naive = compute_kl(norm_test_sz, naive_sz)
    kl_sz_sp = compute_kl(norm_test_sz, sp_sizes)
    kl_iat_naive = compute_kl(norm_test_iat, naive_iat)
    kl_iat_sp = compute_kl(norm_test_iat, sp_iats)

    ks_sz_naive = ks_2samp(norm_test_sz, naive_sz)
    ks_sz_sp = ks_2samp(norm_test_sz, sp_sizes)
    ks_iat_naive = ks_2samp(norm_test_iat, naive_iat)
    ks_iat_sp = ks_2samp(norm_test_iat, sp_iats)

    # --- Chart 1: Distribution Comparison ---
    plt.style.use("seaborn-v0_8-whitegrid")
    fig, axes = plt.subplots(1, 2, figsize=(13, 5), dpi=180)

    axes[0].hist(norm_test_sz, bins=25, alpha=0.55, label="Normal Traffic (C++ DNA)", color="#2b7bba", density=True)
    axes[0].hist(sp_sizes, bins=25, alpha=0.55, label="Silent-Pulse (Adaptive)", color="#2ca02c", density=True)
    axes[0].hist(naive_sz, bins=10, alpha=0.75, label="Naive Covert Beacon", color="#d62728", density=True)
    axes[0].set_title("Packet Size Distribution (Bytes)", fontsize=12, fontweight="bold")
    axes[0].set_xlabel("Packet Size (bytes)")
    axes[0].set_ylabel("Density")
    axes[0].legend()

    axes[1].hist(norm_test_iat / 1000.0, bins=25, alpha=0.55, label="Normal Traffic (C++ DNA)", color="#2b7bba", density=True)
    axes[1].hist(sp_iats / 1000.0, bins=25, alpha=0.55, label="Silent-Pulse (Adaptive)", color="#2ca02c", density=True)
    axes[1].hist(naive_iat / 1000.0, bins=10, alpha=0.75, label="Naive Covert Beacon", color="#d62728", density=True)
    axes[1].set_title("Inter-Arrival Time Distribution (ms)", fontsize=12, fontweight="bold")
    axes[1].set_xlabel("Inter-Arrival Time (ms)")
    axes[1].set_ylabel("Density")
    axes[1].legend()

    fig.suptitle("Silent-Pulse vs Naive Covert Channel: Traffic Distribution Mimicry", fontsize=14, fontweight="bold")
    fig.tight_layout()
    dist_chart = RESULTS_DIR / "distribution_comparison.png"
    fig.savefig(dist_chart)
    plt.close(fig)

    # --- Chart 2: Detection Rate & KL-Divergence Benchmark ---
    fig, axes = plt.subplots(1, 2, figsize=(13, 5), dpi=180)

    labels = ["Normal Traffic\n(False Positive)", "Naive Covert\n(Unshaped)", "Silent-Pulse\n(Adaptive)"]
    ml_vals = [norm_ml, naive_ml, sp_ml]
    colors = ["#2b7bba", "#d62728", "#2ca02c"]
    bars1 = axes[0].bar(labels, ml_vals, color=colors, width=0.55)
    axes[0].set_ylim(0, 112)
    axes[0].set_ylabel("Anomaly Detection Rate (%)")
    axes[0].set_title("Isolation Forest ML Anomaly Detection Rate", fontsize=12, fontweight="bold")
    for bar, val in zip(bars1, ml_vals):
        axes[0].text(bar.get_x() + bar.get_width() / 2.0, val + 2.0, f"{val:.1f}%", ha="center", fontweight="bold")

    kl_labels = ["Size KL\n(Naive)", "Size KL\n(Silent-Pulse)", "Timing KL\n(Naive)", "Timing KL\n(Silent-Pulse)"]
    kl_vals = [kl_sz_naive, kl_sz_sp, kl_iat_naive, kl_iat_sp]
    kl_colors = ["#d62728", "#2ca02c", "#e67e22", "#1f8b4c"]
    bars2 = axes[1].bar(kl_labels, kl_vals, color=kl_colors, width=0.55)
    axes[1].set_ylabel("KL-Divergence (Lower = More Similar to Normal)")
    axes[1].set_title("Statistical Divergence from Normal Network DNA", fontsize=12, fontweight="bold")
    for bar, val in zip(bars2, kl_vals):
        axes[1].text(bar.get_x() + bar.get_width() / 2.0, val + max(kl_vals) * 0.02, f"{val:.3f}", ha="center", fontweight="bold")

    fig.suptitle("Silent-Pulse Defense Evasion & Stealth Benchmark", fontsize=14, fontweight="bold")
    fig.tight_layout()
    bench_chart = RESULTS_DIR / "stealth_benchmark.png"
    fig.savefig(bench_chart)
    plt.close(fig)

    # --- Markdown Graduation Benchmark Report ---
    report_path = RESULTS_DIR / "BENCHMARK_REPORT.md"
    report = f"""# Silent-Pulse: Faz 4 Savunma & Yapay Zeka Kıyaslama Raporu

## 1. Deney Kurulumu
- **Ağ DNA'sı Kaynağı (C++):** `core-cpp/build/sample_dna.json`
- **Silent-Pulse Örnek Sayısı (Rust Loopback UDP):** `{n_eval}` gerçek şifreli paket (X25519 + Forward Secrecy Ratchet + ChaCha20-Poly1305)
- **Ortalama Silent-Pulse Shannon Entropisi:** `{sp_entropies.mean():.2f}` bit/bayt
- **Yerel ML Modeli:** `scikit-learn` Isolation Forest (`n_estimators=200`, `contamination=0.05`, yalnızca normal ağ trafiğiyle eğitildi)
- **Maliyet:** `$0` (100% yerel, sıfır bulut/API kullanımı)

---

## 2. Nicel Kıyaslama Sonuçları

| Trafik Sınıfı | Isolation Forest Anomali Oranı (%) | Suricata Sabit Boyut Kuralı Alarmı (%) | Paket Boyutu KL-Divergence | Zamanlama (IAT) KL-Divergence | KS-Test (Boyut `D` / `p`) | KS-Test (IAT `D` / `p`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal Trafik (Test)** | `{norm_ml:.1f}%` (FP) | `{norm_ids:.1f}%` | `0.000` | `0.000` | `0.000 / 1.000` | `0.000 / 1.000` |
| **Naif Gizli Kanal (64B / 500ms)** | **`{naive_ml:.1f}%`** | **`{naive_ids:.1f}%`** | `{kl_sz_naive:.3f}` | `{kl_iat_naive:.3f}` | `{ks_sz_naive.statistic:.3f} / {ks_sz_naive.pvalue:.2e}` | `{ks_iat_naive.statistic:.3f} / {ks_iat_naive.pvalue:.2e}` |
| **Silent-Pulse (Adaptif Mimicry)** | **`{sp_ml:.1f}%`** | **`{sp_ids:.1f}%`** | **`{kl_sz_sp:.3f}`** | **`{kl_iat_sp:.3f}`** | `{ks_sz_sp.statistic:.3f} / {ks_sz_sp.pvalue:.3f}` | `{ks_iat_sp.statistic:.3f} / {ks_iat_sp.pvalue:.3f}` |

---

## 3. Görsel Kanıtlar

### Trafik Dağılımı Örtüşmesi (Paket Boyutu & Zamanlama)
![Distribution Comparison](distribution_comparison.png)

### ML Anomali Tespiti & KL-Divergence Kıyaslaması
![Stealth Benchmark](stealth_benchmark.png)

---

## 4. Değerlendirme
- Klasik (şekillendirilmemiş) gizli kanal, hem yerel **Isolation Forest** modeli (`{naive_ml:.1f}%`) hem de statik **Suricata** boyut kuralı (`{naive_ids:.1f}%`) tarafından neredeyse tamamen yakalanmıştır.
- **Silent-Pulse**, C++'ın çıkardığı Ağ DNA'sını gerçek zamanlı taklit ederek ML anomali tespit oranını **`{naive_ml:.1f}%` → `{sp_ml:.1f}%`** seviyesine (normal trafiğin yanlış pozitif bandına) düşürmüş ve KL-Divergence sapmasını dramatik biçimde azaltmıştır.
"""
    report_path.write_text(report, encoding="utf-8")

    print("=== Silent-Pulse Phase 4 Benchmark Summary ===")
    print(f"Normal Traffic (FP) : ML={norm_ml:5.1f}% | Suricata-Rule={norm_ids:5.1f}%")
    print(f"Naive Covert Beacon : ML={naive_ml:5.1f}% | Suricata-Rule={naive_ids:5.1f}% | Size-KL={kl_sz_naive:.3f} | IAT-KL={kl_iat_naive:.3f}")
    print(f"Silent-Pulse (Real) : ML={sp_ml:5.1f}% | Suricata-Rule={sp_ids:5.1f}% | Size-KL={kl_sz_sp:.3f} | IAT-KL={kl_iat_sp:.3f}")
    print(f"Saved charts & report in: {RESULTS_DIR}")


if __name__ == "__main__":
    main()
