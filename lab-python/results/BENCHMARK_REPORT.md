# Silent-Pulse: Faz 4 Savunma & Yapay Zeka Kıyaslama Raporu

## 1. Deney Kurulumu
- **Ağ DNA'sı Kaynağı (C++):** `core-cpp/build/sample_dna.json`
- **Silent-Pulse Örnek Sayısı (Rust Loopback UDP):** `300` gerçek şifreli paket (X25519 + Forward Secrecy Ratchet + ChaCha20-Poly1305)
- **Ortalama Silent-Pulse Shannon Entropisi:** `6.89` bit/bayt
- **Yerel ML Modeli:** `scikit-learn` Isolation Forest (`n_estimators=200`, `contamination=0.05`, yalnızca normal ağ trafiğiyle eğitildi)
- **Maliyet:** `$0` (100% yerel, sıfır bulut/API kullanımı)

---

## 2. Nicel Kıyaslama Sonuçları

| Trafik Sınıfı | Isolation Forest Anomali Oranı (%) | Suricata Sabit Boyut Kuralı Alarmı (%) | Paket Boyutu KL-Divergence | Zamanlama (IAT) KL-Divergence | KS-Test (Boyut `D` / `p`) | KS-Test (IAT `D` / `p`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Normal Trafik (Test)** | `4.3%` (FP) | `0.7%` | `0.000` | `0.000` | `0.000 / 1.000` | `0.000 / 1.000` |
| **Naif Gizli Kanal (64B / 500ms)** | **`100.0%`** | **`95.3%`** | `14.176` | `18.908` | `0.993 / 2.66e-174` | `1.000 / 1.48e-179` |
| **Silent-Pulse (Adaptif Mimicry)** | **`4.3%`** | **`2.0%`** | **`0.040`** | **`0.094`** | `0.070 / 0.455` | `0.103 / 0.081` |

---

## 3. Görsel Kanıtlar

### Trafik Dağılımı Örtüşmesi (Paket Boyutu & Zamanlama)
![Distribution Comparison](distribution_comparison.png)

### ML Anomali Tespiti & KL-Divergence Kıyaslaması
![Stealth Benchmark](stealth_benchmark.png)

---

## 4. Değerlendirme
- Klasik (şekillendirilmemiş) gizli kanal, hem yerel **Isolation Forest** modeli (`100.0%`) hem de statik **Suricata** boyut kuralı (`95.3%`) tarafından neredeyse tamamen yakalanmıştır.
- **Silent-Pulse**, C++'ın çıkardığı Ağ DNA'sını gerçek zamanlı taklit ederek ML anomali tespit oranını **`100.0%` → `4.3%`** seviyesine (normal trafiğin yanlış pozitif bandına) düşürmüş ve KL-Divergence sapmasını dramatik biçimde azaltmıştır.
