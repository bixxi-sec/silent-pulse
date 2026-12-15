"""
Silent-Pulse: Flow-Level Sliding-Window ML Stress Test

Unlike single-packet detectors, enterprise network defenses analyze multi-packet
flow windows (variance, skewness, inter-arrival CV, lag-1 autocorrelation, throughput).
This benchmark extracts 8 statistical flow features over sliding windows of W=15
packets and evaluates Isolation Forest, One-Class SVM, and MLP Autoencoder against
Normal Traffic, Naive Covert Flows, and real Silent-Pulse telemetry.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy.stats import skew
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

ROOT = Path(__file__).resolve().parent.parent
DNA_JSON = ROOT / "core-cpp" / "build" / "sample_dna.json"
TELEMETRY_CSV = ROOT / "lab-python" / "results" / "silent_pulse_telemetry.csv"
RESULTS_DIR = ROOT / "lab-python" / "results"

WINDOW_SIZE = 15
STEP_SIZE = 3


def sample_from_quantiles(quantiles: list[float], n: int, rng: np.random.Generator) -> np.ndarray:
    q = np.array(quantiles, dtype=np.float64)
    u = rng.uniform(0.0, len(q) - 1, size=n)
    lo_idx = np.floor(u).astype(int)
    hi_idx = np.minimum(lo_idx + 1, len(q) - 1)
    frac = u - lo_idx
    return q[lo_idx] + frac * (q[hi_idx] - q[lo_idx])


def load_silent_pulse_telemetry(csv_path: Path) -> tuple[np.ndarray, np.ndarray]:
    sizes, iats = [], []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            sizes.append(float(row["packet_size_bytes"]))
            iats.append(float(row["inter_arrival_us"]))
    return np.array(sizes), np.array(iats)


def extract_flow_features(sizes: np.ndarray, iats: np.ndarray) -> np.ndarray:
    """Extracts 8 flow-level features per sliding window of length WINDOW_SIZE."""
    feats = []
    for start in range(0, len(sizes) - WINDOW_SIZE + 1, STEP_SIZE):
        sz = sizes[start : start + WINDOW_SIZE]
        iat = iats[start : start + WINDOW_SIZE]

        mean_sz = float(np.mean(sz))
        std_sz = float(np.std(sz))
        skew_sz = float(skew(sz)) if std_sz > 1e-6 else 0.0

        mean_iat = float(np.mean(iat))
        std_iat = float(np.std(iat))
        cv_iat = std_iat / max(mean_iat, 1.0)

        # Lag-1 autocorrelation of packet sizes within window
        if std_sz > 1e-6:
            c = np.corrcoef(sz[:-1], sz[1:])[0, 1]
            ac1 = float(c) if np.isfinite(c) else 0.0
        else:
            ac1 = 0.0

        total_sec = max(float(np.sum(iat)) / 1_000_000.0, 1e-6)
        bytes_per_sec = float(np.sum(sz)) / total_sec

        feats.append([mean_sz, std_sz, skew_sz, mean_iat, std_iat, cv_iat, ac1, bytes_per_sec])
    return np.array(feats, dtype=np.float64)


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with DNA_JSON.open("r", encoding="utf-8") as f:
        dna = json.load(f)

    sp_sizes, sp_iats = load_silent_pulse_telemetry(TELEMETRY_CSV)
    n_eval = len(sp_sizes)
    rng = np.random.default_rng(1337)

    # Normal baseline streams (train: 3000 pkts -> ~995 windows; test: n_eval pkts)
    norm_train_sz = sample_from_quantiles(dna["packet_size_quantiles"], 3000, rng)
    norm_train_iat = sample_from_quantiles(dna["inter_arrival_us_quantiles"], 3000, rng)

    norm_test_sz = sample_from_quantiles(dna["packet_size_quantiles"], n_eval, rng)
    norm_test_iat = sample_from_quantiles(dna["inter_arrival_us_quantiles"], n_eval, rng)

    # Naive unshaped covert stream (64B +/- 2B, 500ms +/- 10ms)
    naive_sz = rng.normal(loc=64.0, scale=2.0, size=n_eval).clip(58.0, 70.0)
    naive_iat = rng.normal(loc=500_000.0, scale=10_000.0, size=n_eval).clip(450_000.0, 550_000.0)

    F_train = extract_flow_features(norm_train_sz, norm_train_iat)
    F_norm = extract_flow_features(norm_test_sz, norm_test_iat)
    F_naive = extract_flow_features(naive_sz, naive_iat)
    F_sp = extract_flow_features(sp_sizes, sp_iats)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(F_train)
    X_norm = scaler.transform(F_norm)
    X_naive = scaler.transform(F_naive)
    X_sp = scaler.transform(F_sp)

    n_win = len(X_norm)
    y_bin = np.concatenate([np.zeros(n_win), np.ones(n_win)])

    # 1. Isolation Forest
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
    iso.fit(X_train)
    iso_res = (
        float(np.mean(iso.predict(X_norm) == -1) * 100.0),
        float(np.mean(iso.predict(X_naive) == -1) * 100.0),
        float(np.mean(iso.predict(X_sp) == -1) * 100.0),
        float(roc_auc_score(y_bin, np.concatenate([-iso.decision_function(X_norm), -iso.decision_function(X_naive)]))),
        float(roc_auc_score(y_bin, np.concatenate([-iso.decision_function(X_norm), -iso.decision_function(X_sp)]))),
    )

    # 2. One-Class SVM
    svm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")
    svm.fit(X_train)
    svm_res = (
        float(np.mean(svm.predict(X_norm) == -1) * 100.0),
        float(np.mean(svm.predict(X_naive) == -1) * 100.0),
        float(np.mean(svm.predict(X_sp) == -1) * 100.0),
        float(roc_auc_score(y_bin, np.concatenate([-svm.decision_function(X_norm), -svm.decision_function(X_naive)]))),
        float(roc_auc_score(y_bin, np.concatenate([-svm.decision_function(X_norm), -svm.decision_function(X_sp)]))),
    )

    # 3. MLP Autoencoder (8 -> 4 -> 8)
    ae = MLPRegressor(hidden_layer_sizes=(12, 4, 12), activation="relu", max_iter=800, random_state=42)
    ae.fit(X_train, X_train)
    tr_mse = np.mean((X_train - ae.predict(X_train)) ** 2, axis=1)
    thresh = float(np.percentile(tr_mse, 95.0))
    n_mse = np.mean((X_norm - ae.predict(X_norm)) ** 2, axis=1)
    nv_mse = np.mean((X_naive - ae.predict(X_naive)) ** 2, axis=1)
    sp_mse = np.mean((X_sp - ae.predict(X_sp)) ** 2, axis=1)
    ae_res = (
        float(np.mean(n_mse > thresh) * 100.0),
        float(np.mean(nv_mse > thresh) * 100.0),
        float(np.mean(sp_mse > thresh) * 100.0),
        float(roc_auc_score(y_bin, np.concatenate([n_mse, nv_mse]))),
        float(roc_auc_score(y_bin, np.concatenate([n_mse, sp_mse]))),
    )

    # --- Chart ---
    plt.style.use("seaborn-v0_8-whitegrid")
    fig, axes = plt.subplots(1, 2, figsize=(13, 5), dpi=180)
    models = ["Isolation\nForest", "One-Class\nSVM", "MLP\nAutoencoder"]
    x = np.arange(len(models))
    w = 0.25

    norm_r = [iso_res[0], svm_res[0], ae_res[0]]
    naive_r = [iso_res[1], svm_res[1], ae_res[1]]
    sp_r = [iso_res[2], svm_res[2], ae_res[2]]

    axes[0].bar(x - w, norm_r, w, label="Normal Flow (FP)", color="#2b7bba")
    axes[0].bar(x, naive_r, w, label="Naive Covert Flow", color="#d62728")
    axes[0].bar(x + w, sp_r, w, label="Silent-Pulse Flow", color="#2ca02c")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(models)
    axes[0].set_ylim(0, 114)
    axes[0].set_ylabel("Window Anomaly Rate (%)")
    axes[0].set_title(f"Flow-Level Anomaly Detection (W={WINDOW_SIZE} pkts, 8 features)", fontweight="bold")
    axes[0].legend()

    auc_naive = [iso_res[3], svm_res[3], ae_res[3]]
    auc_sp = [iso_res[4], svm_res[4], ae_res[4]]
    axes[1].bar(x - 0.17, auc_naive, 0.34, label="Naive Covert (AUC)", color="#d62728")
    axes[1].bar(x + 0.17, auc_sp, 0.34, label="Silent-Pulse (AUC)", color="#2ca02c")
    axes[1].axhline(0.5, color="#555555", linestyle="--", linewidth=1.2, label="Random Guess (0.50)")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(models)
    axes[1].set_ylim(0, 1.12)
    axes[1].set_ylabel("ROC-AUC")
    axes[1].set_title("Flow-Level Separability (ROC-AUC)", fontweight="bold")
    axes[1].legend()

    fig.suptitle("Silent-Pulse Flow-Level Sliding-Window ML Stress Test", fontsize=14, fontweight="bold")
    fig.tight_layout()
    fig.savefig(RESULTS_DIR / "flow_benchmark.png")
    plt.close(fig)

    report = f"""# Silent-Pulse: Akış Tabanlı (Flow-Level) ML Stres Testi Raporu

- **Pencere Boyutu:** `W = {WINDOW_SIZE}` ardışık paket (adım `stride = {STEP_SIZE}`, `{n_win}` değerlendirme penceresi)
- **Çıkarılan 8 Akış Özelliği:** `mean_size`, `std_size`, `skew_size`, `mean_iat`, `std_iat`, `cv_iat`, `size_autocorr_lag1`, `bytes_per_sec`

| Akış Tabanlı Model | Normal Akış (FP %) | Naif Kanal (%) | Silent-Pulse (%) | ROC-AUC (Naif) | ROC-AUC (Silent-Pulse) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `{iso_res[0]:.1f}%` | **`{iso_res[1]:.1f}%`** | **`{iso_res[2]:.1f}%`** | `{iso_res[3]:.3f}` | **`{iso_res[4]:.3f}`** |
| **One-Class SVM (RBF)** | `{svm_res[0]:.1f}%` | **`{svm_res[1]:.1f}%`** | **`{svm_res[2]:.1f}%`** | `{svm_res[3]:.3f}` | **`{svm_res[4]:.3f}`** |
| **MLP Autoencoder** | `{ae_res[0]:.1f}%` | **`{ae_res[1]:.1f}%`** | **`{ae_res[2]:.1f}%`** | `{ae_res[3]:.3f}` | **`{ae_res[4]:.3f}`** |

![Flow-Level Benchmark](flow_benchmark.png)
"""
    (RESULTS_DIR / "FLOW_BENCHMARK_REPORT.md").write_text(report, encoding="utf-8")

    print("=== Flow-Level ML Stress Test (W=15, 8 features) ===")
    print(f"IsolationForest : Normal={iso_res[0]:4.1f}% | Naive={iso_res[1]:5.1f}% (AUC={iso_res[3]:.3f}) | Silent-Pulse={iso_res[2]:4.1f}% (AUC={iso_res[4]:.3f})")
    print(f"One-Class SVM   : Normal={svm_res[0]:4.1f}% | Naive={svm_res[1]:5.1f}% (AUC={svm_res[3]:.3f}) | Silent-Pulse={svm_res[2]:4.1f}% (AUC={svm_res[4]:.3f})")
    print(f"MLP Autoencoder : Normal={ae_res[0]:4.1f}% | Naive={ae_res[1]:5.1f}% (AUC={ae_res[3]:.3f}) | Silent-Pulse={ae_res[2]:4.1f}% (AUC={ae_res[4]:.3f})")


if __name__ == "__main__":
    main()
