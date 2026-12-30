# Sentinel SOC

OpenSSH, Apache, Linux, HDFS, Windows, Android ve BlueGene/L (BGL) loglarını
ayrıştıran; kural tabanlı tespit, MITRE ATT&CK eşleme ve makine öğrenmesini
birleştiren React tabanlı yerel güvenlik operasyon paneli.

## Geliştiriciler

- Arda Muhammed Çakır
- Ömür Kerem Yeşildağ

## Kurulum ve çalıştırma

```
pip install -r requirements.txt
python main.py
```

Panel: http://127.0.0.1:8080. ML modeli ilk analizde otomatik eğitilir.
Kalıcı pickle/joblib model yükleme güvenlik nedeniyle kullanılmaz; analizlerde
güvenilir kaynak loglarından model bellekte eğitilir.

## Özellikler

- Android BGL OPENSSH WINDOWS LINUX APACHE HDFS 7 log kaynakları
- MITRE ATT&CK teknik eşleme ve saldırı tipi görüntüleme
- Risk puanı: olay şiddeti, tekrar sayısı, kaynağın güvenilirliği ve IP geçmişi
- Log risk etiketleri uygulamaya özgüdür (CVSS güvenlik açıklarını puanlar): 0-29 düşük, 30-59 orta, 60-79 yüksek, 80-100 kritik
- Brute-force detayında en yoğun 5 dakikalık aralıkların grafiği ve açılabilir aktivite tablosu
- Alert/incident oluşturma, atama, durum ve not yönetimi
- Audit log: ban, incident, feedback ve model işlemleri
- Banlı IP listeleme ve kaldırma
- Human-feedback ile supervised model yeniden eğitimi
- Precision, Recall ve false-positive ölçümü
- Model sürümü, kayıtları ve A/B karşılaştırma API'leri
- Model drift ve veri kalitesi ölçümü
- React arayüzünde karanlık/açık tema
- Şüpheli davranışlar için arama, kaynak, önem, adres ve tarih filtreleri
- Sıralama, sayfalama, tablo kolon özelleştirme
- Zaman serisi, kaynak, önem ve risk grafiklerinin genel görünümü
- Şüpheli davranış satırlarından ortada açılan, animasyonlu detay paneli

## Yapı

| Yol | Görev |
|---|---|
| `config.py` | Log kaynakları ve ayarlar |
| `parser/` | Log satırlarını ortak biçime çevirir |
| `detector/` | Brute-force ve şüpheli olay kuralları |
| `detector/mitre.py` | Olay türlerini MITRE ATT&CK teknikleriyle eşler |
| `ml/` | IsolationForest ile nadir satır/IP analizi ve supervised model |
| `web/` | FastAPI API'leri, React paneli, incident, audit ve ban yönetimi |
| `tests/` | Otomatik testler |

## Sık kullanılanlar

- **Testler:** `pip install -r requirements-dev.txt`, ardından `python -m unittest`
- **Modeli yeniden eğitme:** `python -m ml` (sonra sunucuyu yeniden başlatın) veya
  `POST /api/analyze?retrain=true`. Log dosyaları ya da ayrıştırıcı değişince gerekir.
- **Human-feedback eğitimi:** `POST /api/model/feedback-retrain`
- **Model karşılaştırması:** `GET /api/model/compare`
- **Model veri kalitesi/drift:** `GET /api/model/data-quality`
- **Ban yönetimi:** `GET /api/bans`, `POST /api/bans/{ip}`, `DELETE /api/bans/{ip}`
- **Incident yönetimi:** `GET /api/incidents`, `POST /api/incidents`,
  `PATCH /api/incidents/{id}`
- **Audit kayıtları:** `GET /api/audit`
- **Yeni log kaynağı:** `config.py` içindeki `LOG_FILES` listesine ekleyin. Satırlarında
  yıl yazmayan ve yılı bilinen loglar için `LOG_YEARS` değerini de girin.

## Ban önerileri nasıl oluşur?

1. **Kural:** 60 saniyede 5 veya daha fazla başarısız giriş (brute-force).
2. **ML, IP davranışı:** Diğer adreslere göre olağandışı yoğun olan IP.
3. **ML, nadir satır:** Logda çok seyrek görülen bir satırı üreten IP.

Kural bulguları listede önce gelir. İç ağ adresleri ve alan adları önerilmez.

## Güvenlik

- Ban listesi yalnızca kayıttır; güvenlik duvarına kural eklemez.
- Sunucu yalnızca `127.0.0.1` adresini dinler.
- `SENTINEL_PASSWORD` ortam değişkeni tanımlanırsa panel parola ister. HTTP Basic
  parolayı şifrelemez; paneli ağa açacaksanız önüne HTTPS koyun.
- Farklı bir alan adıyla erişim için `SENTINEL_ALLOWED_HOSTS` değerini virgülle ayırarak girin.
- Kalıcı model dosyası pickle/joblib olarak yüklenmez; keyfi kod çalıştırma riski önlenir.
