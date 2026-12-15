# Silent-Pulse Proje Kuralları

Bu workspace üzerinde çalışırken aşağıdaki kurallara kesinlikle uyulmalıdır:

1. **%100 Sıfırdan Geliştirme:** Hazır offensive/C2 framework'leri (Metasploit, Sliver vb.) veya ağır hazır paket analiz kütüphaneleri (Scapy vb.) yerine çekirdek bileşenleri sıfırdan, temiz ve anlaşılır şekilde kodla.
2. **Sıfır Maliyet ($0):** Hiçbir ücretli API, bulut servisi veya paralı araç önerme/kullanma. Tüm geliştirme, test ve AI/ML doğrulama süreçleri tamamen yerel (local) ve ücretsiz olmalı.
3. **Dil Önceliği:**
   - Düşük seviye ağ, ham paket ayrıştırma ve performans kritik kısımlar için **C++**.
   - Kriptografi, bellek güvenliği, durum makinesi ve protokol çekirdeği için **Rust**.
   - Yalnızca yerel ML/istatistiksel analiz, grafik ve lab otomasyonu için **Python**.
4. **Adım Adım ve Öğretici İlerleme:** Kullanıcı her aşamayı anlayarak ilerlemek istiyor. Büyük kod yığınlarını bir anda dökmek yerine `PROJECT_PLAN.md` dosyasındaki fazlara göre adım adım, her adımı derleyip test ederek ilerle.
5. **İzole Lab & Etik Çerçeve:** Tüm testler ve simülasyonlar yalnızca kullanıcının kendi bilgisayarındaki izole laboratuvar ortamında (Docker / loopback) çalışacak şekilde tasarlanmalıdır.
6. **Dil:** Kullanıcıyla Türkçe iletişim kur; kod, yorum satırları ve teknik terimlerde temiz İngilizce mühendislik standartlarını kullan.
7. **Otomatik Git Commit & Push:** Projede yapılan her anlamlı değişiklik ve doğrulama (derleme/test) adımının ardından değişiklikleri temiz bir commit mesajıyla `git add`, `git commit` ve `git push` yaparak otomatik olarak GitHub (`origin/main`) deposuna yükle.
