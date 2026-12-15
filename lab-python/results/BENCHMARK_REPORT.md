# Silent-Pulse: Çoklu AI & Savunma Kıyaslama Raporu

## 1. Deney Kurulumu
- **Ağ DNA'sı Kaynağı (C++):** `core-cpp/build/sample_dna.json`
- **Silent-Pulse Örnek Sayısı (Rust Loopback UDP):** `300` gerçek şifreli paket (İmzasız X25519 + 64-bit Replay Window + Forward Secrecy Ratchet + ChaCha20-Poly1305 + Markov Burst Mimicry)
- **Ortalama Silent-Pulse Shannon Entropisi:** `6.99` bit/bayt
- **Yerel Savunma Modelleri:** `IsolationForest`, `OneClassSVM (RBF)`, `MLP Autoencoder` (tümü yalnızca normal ağ trafiğiyle eğitildi) + `Suricata` statik boyut kuralı

---

## 2. Çoklu Model Tespit & ROC-AUC Sonuçları

| Savunma Modeli | Normal Trafik (FP %) | Naif Gizli Kanal (%) | Silent-Pulse (%) | ROC-AUC (Naif) | ROC-AUC (Silent-Pulse) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `4.7%` | **`100.0%`** | **`7.0%`** | `0.987` | **`0.497`** |
| **One-Class SVM (RBF)** | `6.3%` | **`100.0%`** | **`8.0%`** | `1.000` | **`0.544`** |
| **MLP Autoencoder** | `4.7%` | **`100.0%`** | **`5.7%`** | `1.000` | **`0.503`** |
| **Suricata Sabit Boyut Kuralı** | `2.3%` | **`96.7%`** | **`5.7%`** | — | — |

*(Not: ROC-AUC = `1.000` mükemmel ayrım, `0.500` ise rastgele yazı-tura seviyesinde ayırt edilemezlik anlamına gelir.)*

---

## 3. İstatistiksel Benzerlik Metrikleri (KL-Divergence & KS-Test)

| Trafik Sınıfı | Paket Boyutu KL | Zamanlama (IAT) KL | KS-Test (Boyut `D` / `p`) | KS-Test (IAT `D` / `p`) |
| :--- | :---: | :---: | :---: | :---: |
| **Naif Gizli Kanal (64B / 500ms)** | `13.753` | `19.519` | `0.957 / 2.72e-153` | `1.000 / 1.48e-179` |
| **Silent-Pulse (Markov Adaptive)** | **`0.069`** | **`0.092`** | `0.057 / 0.722` | `0.100 / 0.100` |

---

## 4. Görsel Kanıtlar

### Trafik Dağılımı Örtüşmesi
![Distribution Comparison](distribution_comparison.png)

### Çoklu ML Modeli & KL-Divergence Kıyaslaması
![Stealth Benchmark](stealth_benchmark.png)
