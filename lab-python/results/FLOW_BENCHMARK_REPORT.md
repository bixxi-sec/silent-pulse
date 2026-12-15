# Silent-Pulse: Akış Tabanlı (Flow-Level) ML Stres Testi Raporu

- **Pencere Boyutu:** `W = 15` ardışık paket (adım `stride = 3`, `96` değerlendirme penceresi)
- **Çıkarılan 8 Akış Özelliği:** `mean_size`, `std_size`, `skew_size`, `mean_iat`, `std_iat`, `cv_iat`, `size_autocorr_lag1`, `bytes_per_sec`

| Akış Tabanlı Model | Normal Akış (FP %) | Naif Kanal (%) | Silent-Pulse (%) | ROC-AUC (Naif) | ROC-AUC (Silent-Pulse) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `4.2%` | **`100.0%`** | **`5.2%`** | `1.000` | **`0.560`** |
| **One-Class SVM (RBF)** | `3.1%` | **`100.0%`** | **`12.5%`** | `1.000` | **`0.598`** |
| **MLP Autoencoder** | `2.1%` | **`100.0%`** | **`10.4%`** | `1.000` | **`0.525`** |

![Flow-Level Benchmark](flow_benchmark.png)
