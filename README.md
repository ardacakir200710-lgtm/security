# Sentinel SOC

SSH, Apache, Linux, HDFS ve Windows loglarını ayrıştıran, kural tabanlı tespit ile
makine öğrenmesini birleştiren yerel bir güvenlik paneli.

## Kurulum ve çalıştırma

```
pip install -r requirements.txt
python main.py
```

Panel: http://127.0.0.1:8080. ML modeli ilk analizde otomatik eğitilir ve
`data/models/` altına kaydedilir (git'e eklenmez).

## Yapı

| Yol | Görev |
|---|---|
| `config.py` | Log kaynakları ve ayarlar |
| `parser/` | Log satırlarını ortak biçime çevirir |
| `detector/` | Brute-force ve şüpheli olay kuralları |
| `ml/` | Nadir satırları ve olağandışı IP'leri bulan IsolationForest modelleri |
| `web/` | FastAPI sunucusu ve panel |
| `tests/` | Otomatik testler |

## Sık kullanılanlar

- **Testler:** `pip install -r requirements-dev.txt`, ardından `python -m unittest`
- **Modeli yeniden eğitme:** `python -m ml` (sonra sunucuyu yeniden başlatın) veya
  `POST /api/analyze?retrain=true`. Log dosyaları ya da ayrıştırıcı değişince gerekir.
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
