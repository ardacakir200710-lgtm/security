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

## Ek saldırı kuralları ve telemetri

Analiz mevcut log dosyalarını okur; canlı log kuyruğu/ajanı kurmaz. Yeni bir dosyayı
okutmak için `config.py` içindeki `LOG_FILES` sözlüğüne, var olan parser türlerinden
birini kullanarak kaynak ekleyin. Apache erişim logları `apache` parser'ıyla okunur.
Diğer sistemlerden gelen kayıtlar aşağıdaki ortak JSON Lines biçimine dönüştürülüp
dosyaya yazılabilir; her satır bağımsız bir JSON nesnesi olmalıdır:

```json
{"timestamp":"2026-12-30T12:00:00Z","service":"linux","event":"network_egress","host":"server-1","bytes_sent":1048576}
```

En az `timestamp` (ISO 8601) ve `event` gerekir. JSON kaydı için `LOG_FILES`
girdisindeki parser türü `linux` veya `apache` gibi mevcut bir tür olabilir; JSON
içindeki `service` gerçek kaynağı tanımlar. Kural uyarıları `security_report` ve
`attack_types` içinde görünür.

Eklenen sekiz kural:

1. **HTTP kimlik denemeleri:** Aynı kaynak IP'den 5 dakikada en az 10 adet 401/403.
2. **Web taraması:** Aynı IP'den 5 dakikada en az 20 farklı 404 URI.
3. **Web exploit imzası:** URI'de SQLi, XSS veya path traversal için basit imzalar.
   Bu bir WAF değildir; kodlama çeşitlerini/bağlamı tamamen çözümlemez.
4. **Şüpheli süreç bağlantısı:** `process_network_connection` ve
   `destination_known:false` ya da `destination_reputation:"malicious"`.
5. **Olası veri çıkışı:** Bir hosttan 5 dakikada toplam en az 100 MiB `bytes_sent`.
6. **Ağ bağlantı taraması:** Aynı IP'den 1 dakikada en az 100
   `network_connection`/`new_connection` kaydı.
7. **Olası HTTP flood:** Aynı IP'den 1 dakikada en az 120 HTTP isteği.
8. **Olası ransomware davranışı:** Host/süreç başına 1 dakikada 30 dosya
   değişikliği; `file_encrypted` olayı tek başına uyarı üretir.

Bu uyarılar şüpheli davranış göstergesidir, tek başına saldırı kanıtı değildir.
Yüksek trafik, dışa aktarılan veri ve dosya değişikliği eşiklerini normal iş
yüküne göre kalibre edin. Örnek normalleştirilmiş kayıtlar:

```json
{"timestamp":"2026-12-30T12:00:00Z","service":"edr","event":"process_network_connection","host":"pc-1","process_name":"app","destination_ip":"203.0.113.8","destination_known":false}
{"timestamp":"2026-12-30T12:00:00Z","service":"netflow","event":"network_egress","host":"server-1","bytes_sent":104857600}
{"timestamp":"2026-12-30T12:00:00Z","service":"auditd","event":"file_change","host":"server-1","process_name":"app"}
{"timestamp":"2026-12-30T12:00:00Z","service":"waf","event":"http_exploit_attempt","ip":"198.51.100.8","message":"WAF blocked request"}
```

### Önerilen kaynakları edinme ve bağlama

- **Linux `auth.log` / `secure`:** SSH ve sudo kimlik olaylarıdır. Debian/Ubuntu
  çoğunlukla `/var/log/auth.log`, RHEL türevleri `/var/log/secure` kullanır.
  Başarısız/başarılı SSH girişlerini ve sudo işlemlerini görmeye yarar. Proje
  SSH/syslog satırlarını zaten ayrıştırır. Dosya yoksa dağıtımın rsyslog veya
  eşdeğer syslog servisini etkinleştirin; dosya erişimini kısıtlayın.
- **`journalctl`:** systemd journal kayıtlarını okuyan komuttur. Yeni Linux
  kurulumlarında SSH kaydı journald'da olabilir ve düz `auth.log` bulunmayabilir.
  `journalctl -u ssh --since today` (bazı dağıtımlarda `sshd`) ile kontrol edin;
  `journalctl -u ssh -f` canlı izler. Çıktıyı dosyaya alıp `LOG_FILES`'a
  ekleyebilirsiniz; uygulama journal'ı kendisi takip etmez. Panele gereksiz
  yönetici yetkisi vermeyin.
- **Apache/Nginx access log:** Her HTTP isteğinin istemci IP'si, URI, metodu,
  status code ve yanıt baytlarını kaydeder. Bu sürüm Apache combined biçimini
  ayrıştırır. Apache'de `CustomLog ... combined`, Nginx'te `access_log ... combined`
  benzeri biçimi etkinleştirip dosyayı ayrıca `LOG_FILES`'a ekleyin. Örnek:
  `198.51.100.8 - - [30/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "client"`.
- **Kaynağı uygulamaya ekleme:** Örneğin `config.py` içindeki `LOG_FILES`'a
  `"Apache Access": ("apache", LOG_DIR / "access.log")` veya
  `"SSH Auth": ("ssh", LOG_DIR / "auth.log")` girdisi ekleyin ve logu o dosya
  yoluna yazın/kopyalayın. JSON Lines için de
  `"Host Telemetry": ("linux", LOG_DIR / "telemetry.jsonl")` kullanabilirsiniz.
  Uygulamayı yeniden başlatıp panelden analiz başlatın. Bu bir canlı takip değil;
  analiz anındaki dosyayı baştan okur.
- **ModSecurity/WAF audit log:** WAF'ın isteği neden engellediğini ve kural
  kimliğini kaydeder; yalnızca access log ile görünmeyen exploit denemelerinin
  incelenmesine yardım eder. Önce staging/audit modunda yapılandırın ve logu
  koruyun. Projede ModSecurity'nin çok bölümlü audit biçimi için parser yoktur;
  JSON Lines şemasına (`event:"http_exploit_attempt"`) dönüştürün veya parser ekleyin.
- **Linux auditd / Windows Event Log:** auditd dosya erişimi/değişikliği ve
  süreç olayları; Windows Event Log güvenlik/audit olayları üretir. Yalnızca
  hassas dizin ve gerekli olayları seçin; kapsamlı audit yüksek disk/CPU
  kullanabilir. Kayıtları `file_change`, `file_encrypted` ve
  `process_network_connection` olaylarına dönüştürmek gerekir. Windows tarafı
  Advanced Audit Policy, Windows Event Forwarding veya kurumsal EDR ile toplanır;
  Sentinel bunlara doğrudan bağlanmaz.
- **Zeek, Suricata, firewall/netflow:** Ağ akışı, bağlantı hedefi/portu ve
  Suricata uyarıları sağlar. Zeek `conn.log`, Suricata `eve.json` veya firewall
  akışlarını ortak JSON Lines biçimine dönüştürün. Sensörleri yalnızca
  yönettiğiniz ağda çalıştırın.
- **EDR, DNS ve süreç ağ bağlantıları:** Sürecin hangi alana/IP'ye ne zaman
  bağlandığını ve hedef itibarını ilişkilendirir. Bilinmeyen hedef tek başına
  C2 kanıtı değildir; DNS geçmişi, süreç bilgisi ve tehdit istihbaratıyla
  doğrulayın. EDR kayıtlarını `process_network_connection` olayına eşleyin.
- **Veri sızdırma telemetrisi:** Netflow/firewall `bytes_sent` değerleri çıkış
  hacmini; e-posta güvenlik kayıtları ek/alıcıyı; bulut audit logları dışa
  aktarma/paylaşım işlemlerini gösterir. Sentinel e-posta veya bulut servisine
  bağlanmaz; sağlayıcıya özgü adapter yazıp kayıtları JSON Lines'a dönüştürün.
  Yedekleme gibi olağan büyük aktarımlar için host/servis bazlı eşikler belirleyin.

Güvenli deneme akışı: izole test makinesinde log kaynağını etkinleştirin, meşru
test olayları üretin, dosyayı `LOG_FILES`'a ekleyin, analizi çalıştırın ve
sonuçları kaynak logla karşılaştırıp eşikleri normal trafik altında ayarlayın.
Sentinel otomatik ban veya güvenlik duvarı değişikliği yapmaz.

### Backend ve otomatik ajanı çalıştırma

Otomatik ajan için bağımlılığı bir kez kurun:

```bash
python3 -m pip install -r agent/requirements.txt
```

Backend ve ajan aynı API anahtarını kullanır. Geliştirme terminalinde sunucudan
önce rastgele, yalnızca yerel testte kullanılacak bir değer ayarlayın:

```bash
export SENTINEL_TELEMETRY_API_KEY='local-development-secret-change-me'
python3 main.py
```

Windows PowerShell'de karşılığı:
`$env:SENTINEL_TELEMETRY_API_KEY = "local-development-secret-change-me"`.
Anahtar ayarlanmamışsa ingest endpoint'i `503` döndürür; eksik/yanlış anahtar
`401` döndürür. Bu anahtarı URL'ye koymayın veya kaynak koda eklemeyin.
İsteğe bağlı `SENTINEL_PASSWORD` panel parolası ayarlıysa ajan bu env değerini
Basic Auth için de kullanır. Varsayılan backend yalnızca `127.0.0.1`'de dinler.
`main.py` başladığında ajan aynı bilgisayarda otomatik açılır; yapılandırılmış
`LOG_FILES` kaynaklarını dosya sonundan izler ve ağ bağlantılarını örnekler.
`Ctrl+C` ile backend kapanınca ajan da durur. Ajanı kapatmak isterseniz
`SENTINEL_AUTO_START_AGENT=0` ayarlayın. API anahtarı tanımlı değilse backend
çalışır ama otomatik ajan başlatılmaz.

Ajan kayıt yazma endpoint'i `POST /api/telemetry/ingest` olup tek JSON nesnesi
veya en fazla 100 kayıtlık JSON dizisi kabul eder. Her kayıtta `agent_id`,
`hostname`, `os`, `timestamp` ve `event_type` (`heartbeat`, `log_line` ya da
`network`) bulunur; HTTP isteği `X-API-Key` başlığını taşımalıdır. Gövde 1 MiB
ile sınırlıdır. Panelin okuma endpoint'leri `GET /api/telemetry/summary`,
`GET /api/telemetry/events` ve `GET /api/telemetry/agents` adresleridir.
Heartbeat'i son 45 saniye içinde alınan ajan çevrimiçi sayılır. Varsayılan
`LOG_FILES` örnek veri dosyalarını gösterir; gerçek canlı loglar için bu
ayarları bilgisayardaki gerçek dosya yollarına yönlendirip backend'i yeniden
başlatın. Ajan başlangıçta geçmiş satırları göndermez, yalnızca sonradan eklenen
satırları alır. İzin verilmeyen süreçler atlanır; kalan süreçlerin ağ bağlantıları izlenmeye
devam eder. Bu kısıtlama için ajan tek bir uyarı yazar, her örneklemede tekrar etmez.

Uçtan uca sentetik deneme (gerçek log veya ağ erişimi gerekmez):

```bash
python3 -m agent.telemetry_agent --simulate --once
```

Otomatik ajan çalışırken ayrıca terminal komutu gerekmez. İsteğe bağlı elle
başlatma gerekiyorsa (ör. otomatik ajanı kapattıysanız), ajan CLI'si kullanılabilir:

```bash
python3 -m agent.telemetry_agent \
  --log-tail --log-file ssh=/GERCEK/LOG/DOSYASI \
  --network --network-interval 5
```

`--log-file` tekrarlanabilir; Apache access logu da eklemek için
`--log-file apache=/GERCEK/APACHE/ACCESS.LOG` verin. Elle başlatmada varsayılan
dosyanın sonundan yeni satırları izlemektir; mevcut dosyayı baştan göndermek
için `--from-start` ekleyin. `--simulate` tek batch gönderip çıkar; gerçek
modlar `Ctrl+C` ile kapanır. Ajanın `--api-url` seçeneği backend adresini,
`--agent-id` ise ajan kimliğini belirler. Ağ/süreç bilgileri işletim sisteminin
izinlerine bağlıdır; PID/süreç adı bulunamayınca ajan yine de bağlantıyı gönderir.
İşletim sistemi ağ bağlantısı listesini okumayı reddederse ajan hatayı stderr'e
yazar ve sonraki örnekleme aralığında yeniden dener; Sentinel panelini yönetici
yetkisiyle çalıştırmak gerekmez.

Uzak makineden ajan bağlanacaksa backend'in bind adresi `SENTINEL_HOST`, portu
`SENTINEL_PORT` ile ayarlanmalı ve istemcinin Host adı
`SENTINEL_ALLOWED_HOSTS` listesine eklenmelidir. Varsayılanı değiştirmek,
backend'i ağa açar: yalnızca özel/güvenilir ağda, firewall arkasında ve HTTPS
reverse proxy üzerinden yapın; panel için ayrıca `SENTINEL_PASSWORD` kullanın.

## Güvenlik

- Ban listesi yalnızca kayıttır; güvenlik duvarına kural eklemez.
- Sunucu yalnızca `127.0.0.1` adresini dinler.
- `SENTINEL_PASSWORD` ortam değişkeni tanımlanırsa panel parola ister. HTTP Basic
  parolayı şifrelemez; paneli ağa açacaksanız önüne HTTPS koyun.
- Farklı bir alan adıyla erişim için `SENTINEL_ALLOWED_HOSTS` değerini virgülle ayırarak girin.
- Kalıcı model dosyası pickle/joblib olarak yüklenmez; keyfi kod çalıştırma riski önlenir.
