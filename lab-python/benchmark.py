"""
Silent-Pulse: Multi-Model Local AI Anomaly Detection & Statistical Stealth Benchmark

Evaluates three traffic classes locally across three independent ML anomaly detectors
(Isolation Forest, One-Class SVM, MLP Autoencoder) plus Suricata static rules,
KL-Divergence, KS-Test, and ROC-AUC:
1. Normal Network Traffic (drawn from the C++ `core-cpp` Network DNA profile)
2. Naive Covert Channel (classic fixed-size ~64B, periodic ~500ms beacon)
3. Silent-Pulse Adaptive Channel (loopback encrypted telemetry from Rust `sp-channel`)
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
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

ROOT = Path(__file__).resolve().parent.parent
DNA_JSON = ROOT / "core-cpp" / "build" / "sample_dna.json"
TELEMETRY_CSV = ROOT / "lab-python" / "results" / "silent_pulse_telemetry.csv"
RESULTS_DIR = ROOT / "lab-python" / "results"


def sample_from_quantiles(quantiles: list[float], n: int, rng: np.random.Generator) -> np.ndarray:
    q = np.array(quantiles, dtype=np.float64)
    u = rng.uniform(0.0, len(q) - 1, size=n)
    lo_idx = np.floor(u).astype(int)
    hi_idx = np.minimum(lo_idx + 1, len(q) - 1)
    frac = u - lo_idx
    return q[lo_idx] + frac * (q[hi_idx] - q[lo_idx])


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
    p_prob = (p_hist + 1e-6) / (p_hist.sum() + num_bins * 1e-6)
    q_prob = (q_hist + 1e-6) / (q_hist.sum() + num_bins * 1e-6)
    return float(kl_divergence(p_prob, q_prob))


def simulated_suricata_alert_rate(sizes: np.ndarray) -> float:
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

    # 1. Normal traffic baseline (training & held-out evaluation; uses 21-point ECDF when available)
    if len(dna.get("packet_size_quantiles", [])) >= 2:
        norm_train_sz = sample_from_quantiles(dna["packet_size_quantiles"], 1000, rng)
        norm_test_sz = sample_from_quantiles(dna["packet_size_quantiles"], n_eval, rng)
    else:
        norm_train_sz = sample_from_histogram(dna["packet_size_histogram"], 1000, rng, 1400)
        norm_test_sz = sample_from_histogram(dna["packet_size_histogram"], n_eval, rng, 1400)

    if len(dna.get("inter_arrival_us_quantiles", [])) >= 2:
        norm_train_iat = sample_from_quantiles(dna["inter_arrival_us_quantiles"], 1000, rng)
        norm_test_iat = sample_from_quantiles(dna["inter_arrival_us_quantiles"], n_eval, rng)
    else:
        norm_train_iat = sample_from_histogram(dna["inter_arrival_us_histogram"], 1000, rng, 1_500_000)
        norm_test_iat = sample_from_histogram(dna["inter_arrival_us_histogram"], n_eval, rng, 1_500_000)

    # 2. Naive unshaped covert channel (fixed ~64B beacon every ~500ms)
    naive_sz = rng.normal(loc=64.0, scale=2.0, size=n_eval).clip(58.0, 70.0)
    naive_iat = rng.normal(loc=500_000.0, scale=10_000.0, size=n_eval).clip(450_000.0, 550_000.0)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(np.column_stack([norm_train_sz, norm_train_iat]))
    X_norm = scaler.transform(np.column_stack([norm_test_sz, norm_test_iat]))
    X_naive = scaler.transform(np.column_stack([naive_sz, naive_iat]))
    X_sp = scaler.transform(np.column_stack([sp_sizes, sp_iats]))

    # --- Model 1: Isolation Forest ---
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
    iso.fit(X_train)
    iso_rates = {
        "normal": float(np.mean(iso.predict(X_norm) == -1) * 100.0),
        "naive": float(np.mean(iso.predict(X_naive) == -1) * 100.0),
        "sp": float(np.mean(iso.predict(X_sp) == -1) * 100.0),
    }
    iso_auc_naive = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([-iso.decision_function(X_norm), -iso.decision_function(X_naive)]),
    ))
    iso_auc_sp = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([-iso.decision_function(X_norm), -iso.decision_function(X_sp)]),
    ))

    # --- Model 2: One-Class SVM (RBF kernel) ---
    svm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")
    svm.fit(X_train)
    svm_rates = {
        "normal": float(np.mean(svm.predict(X_norm) == -1) * 100.0),
        "naive": float(np.mean(svm.predict(X_naive) == -1) * 100.0),
        "sp": float(np.mean(svm.predict(X_sp) == -1) * 100.0),
    }
    svm_auc_naive = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([-svm.decision_function(X_norm), -svm.decision_function(X_naive)]),
    ))
    svm_auc_sp = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([-svm.decision_function(X_norm), -svm.decision_function(X_sp)]),
    ))

    # --- Model 3: MLP Autoencoder (Reconstruction Error Anomaly Detector) ---
    ae = MLPRegressor(
        hidden_layer_sizes=(8, 2, 8),
        activation="relu",
        max_iter=500,
        random_state=42,
    )
    ae.fit(X_train, X_train)
    train_mse = np.mean((X_train - ae.predict(X_train)) ** 2, axis=1)
    ae_threshold = float(np.percentile(train_mse, 95.0))

    norm_mse = np.mean((X_norm - ae.predict(X_norm)) ** 2, axis=1)
    naive_mse = np.mean((X_naive - ae.predict(X_naive)) ** 2, axis=1)
    sp_mse = np.mean((X_sp - ae.predict(X_sp)) ** 2, axis=1)

    ae_rates = {
        "normal": float(np.mean(norm_mse > ae_threshold) * 100.0),
        "naive": float(np.mean(naive_mse > ae_threshold) * 100.0),
        "sp": float(np.mean(sp_mse > ae_threshold) * 100.0),
    }
    ae_auc_naive = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([norm_mse, naive_mse]),
    ))
    ae_auc_sp = float(roc_auc_score(
        np.concatenate([np.zeros(n_eval), np.ones(n_eval)]),
        np.concatenate([norm_mse, sp_mse]),
    ))

    # Static Suricata rule alert rate simulation
    norm_ids = simulated_suricata_alert_rate(norm_test_sz)
    naive_ids = simulated_suricata_alert_rate(naive_sz)
    sp_ids = simulated_suricata_alert_rate(sp_sizes)

    # Statistical similarity metrics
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
    axes[0].hist(sp_sizes, bins=25, alpha=0.55, label="Silent-Pulse (Markov Adaptive)", color="#2ca02c", density=True)
    axes[0].hist(naive_sz, bins=10, alpha=0.75, label="Naive Covert Beacon", color="#d62728", density=True)
    axes[0].set_title("Packet Size Distribution (Bytes)", fontsize=12, fontweight="bold")
    axes[0].set_xlabel("Packet Size (bytes)")
    axes[0].set_ylabel("Density")
    axes[0].legend()

    axes[1].hist(norm_test_iat / 1000.0, bins=25, alpha=0.55, label="Normal Traffic (C++ DNA)", color="#2b7bba", density=True)
    axes[1].hist(sp_iats / 1000.0, bins=25, alpha=0.55, label="Silent-Pulse (Markov Adaptive)", color="#2ca02c", density=True)
    axes[1].hist(naive_iat / 1000.0, bins=10, alpha=0.75, label="Naive Covert Beacon", color="#d62728", density=True)
    axes[1].set_title("Inter-Arrival Time Distribution (ms)", fontsize=12, fontweight="bold")
    axes[1].set_xlabel("Inter-Arrival Time (ms)")
    axes[1].set_ylabel("Density")
    axes[1].legend()

    fig.suptitle("Silent-Pulse vs Naive Covert Channel: Traffic Distribution Mimicry", fontsize=14, fontweight="bold")
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "distribution_comparison.png")
    plt.close(fig)

    # --- Chart 2: Multi-Model Detection Rate & KL-Divergence ---
    fig, axes = plt.subplots(1, 2, figsize=(14, 5.2), dpi=180)

    models = ["Isolation\nForest", "One-Class\nSVM", "MLP\nAutoencoder", "Suricata\nStatic Rule"]
    x = np.arange(len(models))
    w = 0.25

    norm_vals = [iso_rates["normal"], svm_rates["normal"], ae_rates["normal"], norm_ids]
    naive_vals = [iso_rates["naive"], svm_rates["naive"], ae_rates["naive"], naive_ids]
    sp_vals = [iso_rates["sp"], svm_rates["sp"], ae_rates["sp"], sp_ids]

    axes[0].bar(x - w, norm_vals, w, label="Normal Traffic (FP)", color="#2b7bba")
    axes[0].bar(x, naive_vals, w, label="Naive Covert (64B/500ms)", color="#d62728")
    axes[0].bar(x + w, sp_vals, w, label="Silent-Pulse (Adaptive)", color="#2ca02c")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(models)
    axes[0].set_ylim(0, 114)
    axes[0].set_ylabel("Anomaly / Alert Rate (%)")
    axes[0].set_title("Multi-Model Detection Comparison", fontsize=12, fontweight="bold")
    axes[0].legend(loc="upper right")
    for idx in range(len(models)):
        axes[0].text(x[idx], naive_vals[idx] + 2, f"{naive_vals[idx]:.0f}%", ha="center", fontsize=8, fontweight="bold")
        axes[0].text(x[idx] + w, sp_vals[idx] + 2, f"{sp_vals[idx]:.1f}%", ha="center", fontsize=8, fontweight="bold")

    kl_labels = ["Size KL\n(Naive)", "Size KL\n(Silent-Pulse)", "Timing KL\n(Naive)", "Timing KL\n(Silent-Pulse)"]
    kl_vals = [kl_sz_naive, kl_sz_sp, kl_iat_naive, kl_iat_sp]
    kl_colors = ["#d62728", "#2ca02c", "#e67e22", "#1f8b4c"]
    bars2 = axes[1].bar(kl_labels, kl_vals, color=kl_colors, width=0.52)
    axes[1].set_ylabel("KL-Divergence (Lower = Closer to Normal)")
    axes[1].set_title("Statistical Divergence from Normal Network DNA", fontsize=12, fontweight="bold")
    for bar, val in zip(bars2, kl_vals):
        axes[1].text(bar.get_x() + bar.get_width() / 2.0, val + max(kl_vals) * 0.02, f"{val:.3f}", ha="center", fontweight="bold")

    fig.suptitle("Silent-Pulse Multi-Model Defense Evasion & Stealth Benchmark", fontsize=14, fontweight="bold")
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "stealth_benchmark.png")
    plt.close(fig)

    # --- Markdown Report ---
    report_path = RESULTS_DIR / "BENCHMARK_REPORT.md"
    report = f"""# Silent-Pulse: Çoklu AI & Savunma Kıyaslama Raporu

## 1. Deney Kurulumu
- **Ağ DNA'sı Kaynağı (C++):** `core-cpp/build/sample_dna.json`
- **Silent-Pulse Örnek Sayısı (Rust Loopback UDP):** `{n_eval}` gerçek şifreli paket (İmzasız X25519 + 64-bit Replay Window + Forward Secrecy Ratchet + ChaCha20-Poly1305 + Markov Burst Mimicry)
- **Ortalama Silent-Pulse Shannon Entropisi:** `{sp_entropies.mean():.2f}` bit/bayt
- **Yerel Savunma Modelleri:** `IsolationForest`, `OneClassSVM (RBF)`, `MLP Autoencoder` (tümü yalnızca normal ağ trafiğiyle eğitildi) + `Suricata` statik boyut kuralı

---

## 2. Çoklu Model Tespit & ROC-AUC Sonuçları

| Savunma Modeli | Normal Trafik (FP %) | Naif Gizli Kanal (%) | Silent-Pulse (%) | ROC-AUC (Naif) | ROC-AUC (Silent-Pulse) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `{iso_rates['normal']:.1f}%` | **`{iso_rates['naive']:.1f}%`** | **`{iso_rates['sp']:.1f}%`** | `{iso_auc_naive:.3f}` | **`{iso_auc_sp:.3f}`** |
| **One-Class SVM (RBF)** | `{svm_rates['normal']:.1f}%` | **`{svm_rates['naive']:.1f}%`** | **`{svm_rates['sp']:.1f}%`** | `{svm_auc_naive:.3f}` | **`{svm_auc_sp:.3f}`** |
| **MLP Autoencoder** | `{ae_rates['normal']:.1f}%` | **`{ae_rates['naive']:.1f}%`** | **`{ae_rates['sp']:.1f}%`** | `{ae_auc_naive:.3f}` | **`{ae_auc_sp:.3f}`** |
| **Suricata Sabit Boyut Kuralı** | `{norm_ids:.1f}%` | **`{naive_ids:.1f}%`** | **`{sp_ids:.1f}%`** | — | — |

*(Not: ROC-AUC = `1.000` mükemmel ayrım, `0.500` ise rastgele yazı-tura seviyesinde ayırt edilemezlik anlamına gelir.)*

---

## 3. İstatistiksel Benzerlik Metrikleri (KL-Divergence & KS-Test)

| Trafik Sınıfı | Paket Boyutu KL | Zamanlama (IAT) KL | KS-Test (Boyut `D` / `p`) | KS-Test (IAT `D` / `p`) |
| :--- | :---: | :---: | :---: | :---: |
| **Naif Gizli Kanal (64B / 500ms)** | `{kl_sz_naive:.3f}` | `{kl_iat_naive:.3f}` | `{ks_sz_naive.statistic:.3f} / {ks_sz_naive.pvalue:.2e}` | `{ks_iat_naive.statistic:.3f} / {ks_iat_naive.pvalue:.2e}` |
| **Silent-Pulse (Markov Adaptive)** | **`{kl_sz_sp:.3f}`** | **`{kl_iat_sp:.3f}`** | `{ks_sz_sp.statistic:.3f} / {ks_sz_sp.pvalue:.3f}` | `{ks_iat_sp.statistic:.3f} / {ks_iat_sp.pvalue:.3f}` |

---

## 4. Görsel Kanıtlar

### Trafik Dağılımı Örtüşmesi
![Distribution Comparison](distribution_comparison.png)

### Çoklu ML Modeli & KL-Divergence Kıyaslaması
![Stealth Benchmark](stealth_benchmark.png)
"""
    report_path.write_text(report, encoding="utf-8")

    print("=== Silent-Pulse Multi-Model Benchmark Summary ===")
    print(f"IsolationForest : Normal={iso_rates['normal']:4.1f}% | Naive={iso_rates['naive']:5.1f}% (AUC={iso_auc_naive:.3f}) | Silent-Pulse={iso_rates['sp']:4.1f}% (AUC={iso_auc_sp:.3f})")
    print(f"One-Class SVM   : Normal={svm_rates['normal']:4.1f}% | Naive={svm_rates['naive']:5.1f}% (AUC={svm_auc_naive:.3f}) | Silent-Pulse={svm_rates['sp']:4.1f}% (AUC={svm_auc_sp:.3f})")
    print(f"MLP Autoencoder : Normal={ae_rates['normal']:4.1f}% | Naive={ae_rates['naive']:5.1f}% (AUC={ae_auc_naive:.3f}) | Silent-Pulse={ae_rates['sp']:4.1f}% (AUC={ae_auc_sp:.3f})")
    print(f"KL-Divergence   : Size {kl_sz_naive:.3f} -> {kl_sz_sp:.3f} | IAT {kl_iat_naive:.3f} -> {kl_iat_sp:.3f}")


if __name__ == "__main__":
    main()
