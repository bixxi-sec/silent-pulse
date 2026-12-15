# Silent-Pulse: Adaptive Zero-Noise Passive Recon & Protocol-Mimicking Covert Channel Engine

## 1. Proje Özeti & Hedef
**Silent-Pulse**, izole laboratuvar ortamında ağ güvenliği, Red Teaming ve savunma görünürlüğü testleri için **%100 sıfırdan** geliştirilen, düşük izli (stealth) bir ağ mühendisliği ve kriptografi platformudur.

Sistemin temel fikri tek bir akıllı döngüye dayanır:
1. **Pasif Keşif & Ağ DNA'sı Çıkarma (C++):** Ağda tek bir aktif tarama paketi göndermeden trafiği dinler; cihazları, işletim sistemlerini, servisleri (TLS/TCP parmak izi) haritalar ve o ağa özgü normal trafik istatistiklerini (paket boyutu, zamanlama dağılımı) öğrenir.
2. **Özel Kriptografi Katmanı (Rust):** İletilecek veriyi sıfırdan/çekirdek düzeyinde kurgulanan modern kriptografi (ephemeral anahtar değişimi, forward secrecy, AEAD şifreleme ve trafik-uyumlu kodlama) ile korur.
3. **Adaptif Protocol Mimicry & Gizli Kanal (Rust + C++):** 1. aşamada öğrenilen *Ağ DNA'sını* kullanarak şifreli trafiği hedef ağın doğal trafik ritmine ve paket boyutlarına birebir benzetir.
4. **Yerel AI & Savunma Kıyaslama Labı (Python + Docker, $0):** Tamamen yerel çalışan açık kaynaklı savunma araçlarına (Suricata, Zeek) ve yerel bir ML anomali tespit modeline karşı sistemin görünmezlik skorunu matematiksel olarak ölçer.

---

## 2. Temel Kısıtlar & Mühendislik İlkeleri
- **%100 Sıfırdan (From Scratch):** Hazır offensive/C2 framework'leri (Metasploit, Sliver, Scapy vb.) kullanılmayacak; çekirdek bileşenler doğrudan tarafımızdan yazılacak.
- **Sıfır Maliyet ($0):** Ücretli API, bulut sunucu veya paralı lisans yok. Her şey yerel makinede ve açık kaynak araçlarla çalışacak.
- **Dil Önceliği:**
  - **C++:** Düşük seviye ham paket yakalama/enjeksiyon, sıfırdan protokol ayrıştırma (Ethernet/IP/TCP/UDP/DNS/TLS).
  - **Rust:** Bellek güvenli kriptografi motoru, durum makinesi (state machine), adaptif gizli kanal çekirdeği.
  - **Python:** Yalnızca yerel ML/istatistiksel doğrulama, grafik/raporlama ve Docker lab test orkestrasyonu.
- **Etik & Lab Kapsamı:** Tüm geliştirmeler ve testler yalnızca kullanıcıya ait izole yerel laboratuvar (Docker / loopback / sanal ağ) ortamında yapılacaktır.

---

## 3. Planlanan Klasör Yapısı

```text
silent-pulse/
├── .agents/
│   └── rules/
│       └── project-rules.md       # Antigravity IDE otomatik proje kuralları
├── PROJECT_PLAN.md                # Bu mimari ve yol haritası belgesi
├── core-cpp/                      # Faz 1 & 3: C++ ham paket yakalayıcı, parser ve enjektör
├── core-rust/                     # Faz 2 & 3: Rust kriptografi ve adaptif gizli kanal çekirdeği
├── lab-python/                    # Faz 4: Yerel ML anomali modeli, istatistik ve grafikler
└── docker-lab/                    # İzole test ortamı (Suricata/Zeek + kurban/hedef konteynerler)
```

---

## 4. Geliştirme Fazları (Yol Haritası)

### Faz 1: C++ Sıfırdan Pasif Paket Yakalayıcı & Ağ Profilleyici (`core-cpp`)
- [x] CMake proje iskeletinin kurulması ve derleme ortamının doğrulanması.
- [x] Ham ağ çerçevelerini (Ethernet, IPv4, TCP, UDP) sıfırdan parse eden yapıların yazılması.
- [x] Pasif OS & Servis parmak izi çıkarma (TCP TTL, Window Size, Options, TLS ClientHello / JA3).
- [x] "Ağ DNA'sı" istatistik motoru: paket boyutu histogramı ve paketler arası zamanlama (inter-arrival time) profilinin JSON/binary olarak dışa aktarılması.

### Faz 2: Rust Kriptografi Çekirdeği (`core-rust`)
- [x] Cargo workspace kurulumu.
- [x] Anahtar değişimi (Ephemeral ECDH / X25519) ve oturum anahtarı türetme (HKDF / Forward Secrecy ratcheting).
- [x] AEAD şifreleme katmanı (ChaCha20-Poly1305) ve özel ikili çerçeve (binary framing) formatı.
- [x] Entropi ve boyut şekillendirme (padding / traffic-safe encoding).

### Faz 3: Adaptif Protocol Mimicry & C++ / Rust Entegrasyonu
- [x] C++ profil motoru ile Rust çekirdeği arasında temiz köprü (FFI veya yerel IPC).
- [x] Öğrenilen ağ profiline göre dinamik zamanlama ve paket boyutu üreten adaptif gönderici/alıcı.
- [x] İzole yerel ağda uçtan uca sessiz veri aktarım testi.

### Faz 4: Yerel AI & Savunma Kıyaslama Labı (`lab-python` + `docker-lab`)
- [x] Docker Compose ile izole test ağı (normal trafik üretici + Silent-Pulse + Suricata/Zeek).
- [x] Python ile yerel ML anomali tespit modeli (Isolation Forest / Autoencoder) eğitimi.
- [x] Kıyaslama metrikleri: Suricata alarm sayısı, ML tespit oranı, KL-Divergence / KS-Test benzerlik grafikleri ve bitirme sunumu raporu.
