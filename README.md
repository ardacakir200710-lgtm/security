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
python -m web.auth add-user
python main.py
```

İlk komutla en az 12 karakterli parolaya sahip panel kullanıcısı oluşturun.
Panel: http://127.0.0.1:8080. ML modeli biriken canlı loglarla eğitilip
`data/models/log_anomaly.npz` dosyasına kaydedilir; yeni kayıt geldikçe sonraki
analiz modeli yeniler. Dosya yalnızca sayı ve metin dizileri içerir;
pickle/joblib güvenlik nedeniyle kullanılmaz.

## Özellikler

- OpenSSH, Apache/Nginx, Linux, auth.log, journald, HDFS, Windows, Android ve BGL canlı log takibi
- Panelden log kaynağı ekleme ve kaldırma
- MITRE ATT&CK teknik eşleme ve saldırı tipi görüntüleme
- Risk puanı: olay şiddeti, tekrar sayısı, kaynağın güvenilirliği ve IP geçmişi
- Log risk etiketleri uygulamaya özgüdür (CVSS güvenlik açıklarını puanlar): 0-29 düşük, 30-59 orta, 60-79 yüksek, 80-100 kritik
- Brute-force detayında en yoğun 5 dakikalık aralıkların grafiği ve açılabilir aktivite tablosu
- Alert/incident oluşturma, atama, durum, not, metin/URL kanıtı ve olay geçmişi
- Önem/kaynak filtreli tarayıcı bildirimleri ve isteğe bağlı sunucu webhook'u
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

- **Testler:** `pip install -r requirements-dev.txt`, ardından `python -m unittest`.
  Canlı log entegrasyon testleri gerçek servis veya ağ kullanmadan
  `agent.log_simulator` tarafından üretilen biçimleri kullanır.
- **Modeli yeniden eğitme:** `python -m ml` modeli `data/telemetry.sqlite3` içindeki
  canlı loglarla eğitir. Yeni kayıt geldiyse analiz modeli zaten yeniden eğitir.
  Her kaynak için en yeni 5000 kayıt kullanılır. Bir kaynakta en az 500 kayıt ve 1
  saatlik veri birikene kadar model kurulmaz ve ML önerisi üretilmez; kural tabanlı
  tespit bu sürede de çalışır.
  `POST /api/analyze?retrain=true` kayıtlı modeli yok sayıp yeniden eğitir.
- **Bellek:** ML işleri `web/worker.py` ile ayrı ve kısa ömürlü bir süreçte çalışır.
  scikit-learn/scipy sunucuya yüklenmez, iş bitince belleğin tamamı geri verilir.
- **Geri bildirim:** Bulgu detayındaki "Beklenen" / "Beklenmeyen" düğmeleri veya
  `POST /api/feedback`. Bir serviste iki etiketten de örnek varsa sonraki ML analizi bu
  kayıtlarla model eğitir ve benzer bulguların yanında görüşünü gösterir. Bütün
  şüpheli satırları "Beklenen" olan adres için ML önerisi üretilmez. Kural bulguları
  gizlenmez, puanları değişmez.
- **Geri bildirim modelinin ölçümü:** `POST /api/model/feedback-retrain`. Her mesaj, onu
  görmemiş bir modelle tahmin edilir (çapraz doğrulama). Her sınıfta en az 2 farklı mesaj
  yoksa ölçüm yapılmaz. Sayı dışında aynı olan mesajlar tek örnektir, son etiket geçerlidir.
- **Model karşılaştırması:** `GET /api/model/compare`
- **Model veri kalitesi/drift:** `GET /api/model/data-quality`. Drift, her kaynağın zamana
  göre eski ve yeni yarısını karşılaştırır; genel değer en çok değişen kaynağındır.
- **Ban yönetimi:** `GET /api/bans`, `POST /api/bans/{ip}`, `DELETE /api/bans/{ip}`
- **Incident yönetimi:** `GET /api/incidents`, `POST /api/incidents`,
  `PATCH /api/incidents/{id}`
- **Bildirim tercihleri:** Panelde **Bildirim Tercihleri** sayfası önem/kaynak filtrelerini
  ayarlar. Bu filtreler panel kullanıcıları arasında ortaktır ve
  `data/notifications.json` dosyasında saklanır. Tarayıcı bildirimi izni ise yalnızca
  etkinleştirildiği tarayıcıda tutulur.
- **Webhook:** URL'yi yalnızca sunucu ortamında `SENTINEL_ALERT_WEBHOOK_URL` olarak,
  HTTPS adresiyle ayarlayın; URL/gizli bilgi arayüzde gösterilmez. Webhook isteği
  alarm tipi, önem, kaynak, makine adı, IP ve zaman bilgisini gönderir; ham log
  mesajını göndermez. Panelden webhook'u ve önem/kaynak filtrelerini etkinleştirin.
- **Audit kayıtları:** `GET /api/audit`
- **Yeni log kaynağı:** Genel Bakış'taki "Log Kaynağı Ekle" düğmesini kullanın. Dosya
  Sentinel'in çalıştığı bilgisayarda olmalı ve desteklenen türlerden birine uymalıdır.
  Ajan değişikliği yeniden başlatmadan uygular ve yalnızca eklendikten sonra yazılan
  satırları okur. Kaynaklar `data/log_sources.json` dosyasında saklanır, ekleme ve
  silme audit log'a yazılır. `data/` altındaki dosyalar kaynak olarak eklenemez.
  API: `GET /api/sources`, `POST /api/sources` (`title`, `log_type`, `path`),
  `DELETE /api/sources/{id}`. Kaynağı silmek geçmiş olay ve bulguları silmez.

## Ban önerileri nasıl oluşur?

Kurallar canlı loglarda anında çalışır ve ban önerir:

1. **Brute-force:** 60 saniyede 5 veya daha fazla başarısız giriş.
2. **Yavaş brute-force:** 24 saatte en az 10 başarısız giriş ve hiç başarılı giriş yok.
3. **Kullanıcı adı taraması:** 24 saatte en az 3 farklı geçersiz kullanıcı adı ve hiç
   başarılı giriş yok.

ML analizi, diğer adreslere göre olağandışı yoğun IP'leri ekler. Öneriler panelde
**IP Ban Yönetimi** sayfasında güven düzeyiyle listelenir:

| Düzey | Anlamı |
|---|---|
| Kural + ML · Yüksek güven | İkisi de aynı adresi işaretledi |
| Kural · Kesin eşik | Kural eşiği aşıldı |
| Yalnızca ML · İncele | Kural kanıtı yok; banlamadan önce inceleyin |

Nadir log satırları yalnızca anomali olarak gösterilir, ban önerisi üretmez: nadir
olmak tehlikeli olmak değildir. İç ağ adresleri ve alan adları önerilmez. Bir adresin
bütün şüpheli satırları geri bildirimde "Beklenen" sayıldıysa ML o adresi önermez.

**Doğruluk ölçümü:** `python -m tests.detection_benchmark`, saldırganları önceden bilinen
sentetik SSH senaryolarında doğru, yanlış ve kaçan önerileri tablo olarak yazar.
`tests/test_detection_quality.py` aynı ölçümü test takımında çalıştırır ve doğruluk
eşiğin altına düşerse başarısız olur. Sonuç gerçek trafikteki başarının garantisi değildir.

## Ek saldırı kuralları ve telemetri

Canlı Telemetri sekmesi
ajanın takip ettiği eklenen satırları ve endpoint bağlantı metadatasını gösterir.
Geliştirme/test varsayılanında `python main.py`, sentetik sunucu log üreticisini ve
ajanı otomatik başlatır. Üretici gerçek protokollere benzeyen zararsız loglar yazar;
gerçek ağ saldırısı veya sisteme giriş denemesi yapmaz.

Ek saldırı kuralları:

```json
{"timestamp":"2026-12-30T12:00:00Z","service":"linux","event":"network_egress","host":"server-1","bytes_sent":1048576}
```

En az `timestamp` (ISO 8601) ve `event` gerekir. JSON kaydı için eklenen kaynağın log türü `linux` veya `apache` gibi mevcut bir tür olabilir; JSON
içindeki `service` gerçek kaynağı tanımlar. Kural uyarıları `security_report` ve
`attack_types` içinde görünür.

Eklenen dokuz kural:

1. **HTTP kimlik denemeleri:** Aynı kaynak IP'den 5 dakikada en az 10 adet 401/403.
2. **Web taraması:** Aynı IP'den 5 dakikada en az 20 farklı 404 URI.
3. **Web exploit imzası:** URI'de SQLi, XSS veya path traversal için basit imzalar.
   Bu bir WAF değildir; kodlama çeşitlerini/bağlamı tamamen çözümlemez.
4. **Şüpheli süreç bağlantısı:** `process_network_connection` ve
   `destination_known:false` (düşük) ya da `destination_reputation:"malicious"` (yüksek).
5. **Olası veri çıkışı:** Bir hosttan 5 dakikada toplam en az 100 MiB `bytes_sent`.
6. **Ağ bağlantı taraması:** Aynı IP'den 1 dakikada en az 100
   `network_connection`/`new_connection` kaydı; hedef bilgisi varsa en az 20 farklı hedef.
7. **Olası HTTP flood:** Aynı IP'den 1 dakikada en az 120 HTTP isteği.
8. **Olası ransomware davranışı:** Host/süreç başına 1 dakikada 30 dosya
   değişikliği (orta); `file_encrypted` olayı tek başına kritik uyarı üretir.
9. **Dağıtık HTTP flood göstergesi:** Aynı hosta 1 dakikada en az 600 HTTP
   isteğinin en az 10 farklı kaynak IP'den gelmesi ve bu kaynakların her birinin
   en az 10 istek üretmesi `possible_ddos` uyarısı üretir. Bu eşik bir sezgisel
   göstergedir; gerçek access loglarıyla beslenmeli ve normal trafik düzeyine göre
   ayarlanmalıdır.

Bu uyarılar şüpheli davranış göstergesidir, tek başına saldırı kanıtı değildir.
Yüksek trafik, dışa aktarılan veri ve dosya değişikliği eşiklerini normal iş
yüküne göre kalibre edin. Örnek normalleştirilmiş kayıtlar:

```json
{"timestamp":"2026-12-30T12:00:00Z","service":"edr","event":"process_network_connection","host":"pc-1","process_name":"app","destination_ip":"203.0.113.8","destination_known":false}
{"timestamp":"2026-12-30T12:00:00Z","service":"netflow","event":"network_egress","host":"server-1","bytes_sent":104857600}
{"timestamp":"2026-12-30T12:00:00Z","service":"auditd","event":"file_change","host":"server-1","process_name":"app"}
{"timestamp":"2026-12-30T12:00:00Z","service":"waf","event":"http_exploit_attempt","ip":"198.51.100.8","message":"WAF blocked request"}
```

### Yanlış pozitifleri azaltan kararlar

- **Ters DNS uyarısı:** OpenSSH'nin `reverse mapping checking getaddrinfo ... POSSIBLE
  BREAK-IN ATTEMPT!` satırı yalnızca ters ve ileri DNS kayıtlarının uyuşmadığını
  söyler, sızma kanıtı değildir. `reverse_dns_mismatch` (INFO) olarak ayrıştırılır.
  Aynı IP 60 saniye içinde başarısız giriş veya geçersiz kullanıcı denemesi de
  yaparsa IP başına tek, düşük önemli `ssh_reconnaissance` (T1595) uyarısı oluşur.
  Kural OpenSSH, `auth.log` ve journald kaynaklarında aynı çalışır.
- **Tekil HTTP yanıtları:** Tek 401/403/500/503 uyarı değildir. 401/403 için 5 dakikada
  10, 500/503 için aynı hedefte 5 dakikada 20 yanıt aranır.
- **Başarısız giriş:** Brute-force veya geçersiz kullanıcı yoksa bir adres en az 3
  denemede rapora girer. Aynı denemenin PAM satırı ayrıca raporlanmaz.
- **İşletim mesajları:** INFO düzeyindeki Windows bakım hataları, düzeltilmiş BGL
  donanım hataları ve olağan Android uyarıları alarm değildir. HDFS aktarım
  uyarıları aynı düğümde 5 dakikada 5 kez görülürse bildirilir.
- **Kanıta göre önem:** Bilinmeyen hedefe bağlantı düşük, zararlı itibarlı hedef yüksek;
  çok sayıda dosya değişikliği orta, `file_encrypted` kritiktir.

### Gerçek sistem loglarını bağlama

- **Linux `auth.log` / `secure`:** SSH ve sudo kimlik olaylarıdır. Debian/Ubuntu
  çoğunlukla `/var/log/auth.log`, RHEL türevleri `/var/log/secure` kullanır.
  Başarısız/başarılı SSH girişlerini ve sudo işlemlerini görmeye yarar. `auth`
  parser'ı yıl içermeyen syslog zamanını güncel tarihe göre yorumlar. Dosya yoksa
  dağıtımın rsyslog veya eşdeğer syslog servisini etkinleştirin; dosya erişimini
  kısıtlayın.
- **`journalctl`:** systemd journal kayıtlarını okuyan komuttur. Yeni Linux
  kurulumlarında SSH kaydı journald'da olabilir ve düz `auth.log` bulunmayabilir.
  `SENTINEL_LOG_MODE=system` altında uygun bir auth dosyası yoksa Linux'ta ajan
  `journalctl --follow --lines=0 --output=short-iso-precise` ile yeni kayıtları
  izler. `journal` parser'ı bu biçimi destekler. Ajanı gereksiz yönetici yetkisiyle
  çalıştırmayın.
- **Apache/Nginx access log:** Her HTTP isteğinin istemci IP'si, URI, metodu,
  status code ve yanıt baytlarını kaydeder. Bu sürüm Apache combined biçimini
  ayrıştırır. `SENTINEL_LOG_MODE=system`, yaygın Apache/Nginx erişim logu yollarını
  otomatik arar ve varsayılan olarak ilk bulunan web logunu seçer; proxy arkasında
  aynı isteğin iki kez sayılmasını önler. Başka yol kullanılıyorsa
  `SENTINEL_APACHE_ACCESS_LOG` veya `SENTINEL_NGINX_ACCESS_LOG` ayarlayın. Örnek:
  `198.51.100.8 - - [30/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "client"`.
- **Ek log kaynakları:** `SENTINEL_SSH_LOG`, `SENTINEL_LINUX_LOG`,
  `SENTINEL_HDFS_LOG`, `SENTINEL_WINDOWS_LOG`, `SENTINEL_ANDROID_LOG` ve
  `SENTINEL_BGL_LOG` ile ilgili gerçek dosya yolları verilebilir veya kaynak
  panelden eklenebilir.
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
test olayları üretin, dosyayı panelden log kaynağı olarak ekleyin ve
sonuçları kaynak logla karşılaştırıp eşikleri normal trafik altında ayarlayın.
Sentinel otomatik ban veya güvenlik duvarı değişikliği yapmaz.

### Backend ve otomatik ajanı çalıştırma

Proje bağımlılıkları (`pip install -r requirements.txt`) ağ telemetrisi
bağımlılığını da kurar; ajan proje içinde gelir, ayrıca indirip kurmanız gerekmez.
API anahtarı ilk çalıştırmada `data/.telemetry_api_key` dosyasına rastgele
üretilip kaydedilir ve sonraki açılışlarda aynı anahtar kullanılır. Dosya git
dışında tutulur ve yalnızca yerel kullanıcı tarafından okunabilir. İsterseniz
`SENTINEL_TELEMETRY_API_KEY` ortam değişkeniyle dosya yerine kendi anahtarınızı
belirleyebilirsiniz.

```bash
python3 -m web.auth add-user
python3 main.py
```

İlk çalıştırmadan önce `add-user` komutuyla operatör hesabı oluşturun. Komut
kullanıcı adını terminalden, parolayı gizli prompt ile alır; web üzerinden kayıt
kapalıdır. Hesap eklemek, parola değiştirmek ve kullanıcı silmek için sırasıyla
`python3 -m web.auth add-user`, `python3 -m web.auth change-password` ve
`python3 -m web.auth remove-user` komutlarını kullanın.

İstemci anahtarı eksik/yanlışsa ingest endpoint'i `401` döndürür. Anahtarı
URL'ye koymayın veya kaynak koda eklemeyin.
Panel hesabı ve ajan API anahtarı birbirinden bağımsızdır. Kullanıcı adı veritabanında
sunucu gizli anahtarıyla HMAC'lenir; parola her kullanıcıya özel salt ve scrypt ile
özetlenir. Veritabanı ve gizli anahtar yerel `data/` altında, yalnızca kullanıcı
okuyabilir izinlerle saklanır; yedek alırken ikisini birlikte koruyun. Tüm hesaplar
panelde yönetici yetkisine sahiptir.
Varsayılan backend yalnızca `127.0.0.1`'de dinler.
`main.py` varsayılan `SENTINEL_LOG_MODE=simulated` modunda canlı log simülatörünü
ve ajanı başlatır. Simülatör mevcut SSH, Apache, Linux, HDFS, Windows, Android ve
BGL biçimlerinin yanında `auth.log` ve journald biçiminde satırları
`data/live-logs/` altına ekler; ajan bu dosyaları dosya sonundan izler ve ağ
bağlantı metadatasını örnekler. Canlı Telemetri sayfası sistem loglarını,
endpoint ağ olaylarını ve bunlardan üretilen uyarıları ayrı akışlarda gösterir.
Genel Bakış sayfası kaynak başına okunan kayıt sayısını, son sekiz canlı log kaydını, parser analizini ve varsa kural
uyarılarını gösterir; veriler dört saniyede bir yenilenir. Aynı sayfadaki
Şüpheli Davranışlar tablosu canlı log bulgularını gösterir; yeni bulgular SSE ile
anında eklenir
(`GET /api/telemetry/findings`). Canlı olaylar, uyarılar ve bulgu özetleri
`data/telemetry.sqlite3` dosyasına kaydedilir; sunucu yeniden başladığında da
API'de görünür. SQLite yolu `SENTINEL_TELEMETRY_DB` ile değiştirilebilir. Canlı
kural motorunun kısa dönem korelasyon pencereleri ise yeniden başlatmada sıfırlanır.
İstekler API'nin kayıt ve gövde boyutu sınırlarına göre otomatik bölünür; geçici
HTTP hatalarında yeniden gönderim aynı olay kimliklerini kullanır.
`data/live-logs/` klasörü Git'e eklenmez. Ajanı elle başlatıyorsanız panelden eklenen
kaynakların izlenmesi için `--sources-file data/log_sources.json` verin.
`Ctrl+C` ile backend kapanınca ajan da durur. Ajanı kapatmak isterseniz
`SENTINEL_AUTO_START_AGENT=0` ayarlayın.

Gerçek Linux sunucu loglarını kullanmak için `SENTINEL_LOG_MODE=system` ile
başlatın. Sistem modu simülatörü kapatır; mevcut `auth.log`/`secure` ve
Apache/Nginx erişim loglarını bulmayı dener, ayrıca auth dosyası yoksa Linux'ta
`journalctl` kullanır. `SENTINEL_JOURNALCTL=1` ile journald'ı zorlayabilir,
`SENTINEL_JOURNALCTL=0` ile kapatabilirsiniz. Aynı auth olaylarını hem dosyadan
hem journald'dan toplamak denemeleri iki kez sayabilir; normalde ikisinden birini
kullanın. Bu modda dosya izinlerini yönetici yetkisi vermeden yapılandırın.

Panel açık ve varsayılan simülasyon modu çalışırken DDoS alarm akışını güvenle
denemek için ayrı bir terminalde çalıştırın:

```bash
python3 -m agent.log_simulator --scenario ddos
```

`python3 main.py` açıldığında simülatör ve ajan kendiliğinden başlar. Simülatör
normal logların arasına rastgele zamanlarda (varsayılan aralıkla 10-30 sn'de bir) SSH
brute-force, web taraması, SQLi imzası veya 403 denemeleri yazar; ajan bunları
hemen okur. Yalnızca normal log üretmek için:

```bash
SENTINEL_SIMULATOR_SCENARIO=normal python3 main.py
```

Bu komut ağa trafik göndermez; yalnızca test için 10 ayrılmış TEST-NET kaynak
adresinden toplam 600 Apache biçimli erişim satırını canlı loga ekler. Ajan
satırları alıp `possible_ddos` uyarısını üretmelidir. Kural 60 saniyede aynı
host için en az 600 HTTP isteği ve en az 10 farklı kaynak gerektirir. Otomatik
simülatör bu yoğunlukta DDoS trafiği üretmez. Tek kaynaklı `http_flood`
sayımı ise aynı hedef ve URI için yapılır; farklı sayfalara giden istekler
birbirine eklenmez.

Ajan kayıt yazma endpoint'i `POST /api/telemetry/ingest` olup tek JSON nesnesi
veya en fazla 100 kayıtlık JSON dizisi kabul eder. Her kayıtta `agent_id`,
`hostname`, `os`, `timestamp` ve `event_type` (`heartbeat`, `log_line` ya da
`network`) bulunur; HTTP isteği `X-API-Key` başlığını taşımalıdır. Gövde 1 MiB
ile sınırlıdır. İsteğe bağlı `event_id` aynı ajan için tekrar gönderilen
kayıtların çift sayılmasını önler; ajan bunu log ve ağ kayıtlarına otomatik ekler.
Panelin okuma endpoint'leri `GET /api/telemetry/summary`,
`GET /api/telemetry/events` ve `GET /api/telemetry/agents` adresleridir.
Heartbeat'i son 45 saniye içinde alınan ajan çevrimiçi sayılır. Ajan başlangıçta
geçmiş satırları göndermez, yalnızca sonradan eklenen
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

`--log-file` tekrarlanabilir; kaydı panelde belirli bir adla göstermek için
`--log-source "AD=TÜR=YOL"` kullanın; Apache access logu da eklemek için
`--log-file apache=/GERCEK/APACHE/ACCESS.LOG` verin. Elle başlatmada varsayılan
dosyanın sonundan yeni satırları izlemektir; mevcut dosyayı baştan göndermek
için `--from-start` ekleyin. Kurallar satırda yazan zamanı kullanır, okunma anını değil;
saat dilimi yazmayan satırlar ajanın bildirdiği `utc_offset_minutes` ile UTC'ye çevrilir. `--simulate` tek batch gönderip çıkar; gerçek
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
reverse proxy üzerinden yapın. Ağ arayüzüne bind edildiğinde oturum çerezi varsayılan
olarak `Secure` olur; HTTPS reverse proxy kullanın ve gerekirse
`SENTINEL_COOKIE_SECURE=1` ayarlayın.

## Güvenlik

- Ban listesi yalnızca kayıttır; güvenlik duvarına kural eklemez.
- Sunucu yalnızca `127.0.0.1` adresini dinler.
- Panel oturumu 8 saat sonra biter; çerez `HttpOnly`, `SameSite=Strict` ve
  ağ bind'inde `Secure` bayraklıdır. Çıkış, sunucu tarafındaki oturumu iptal eder.
- Giriş hataları kullanıcı varlığını açıklamaz; her kaynak adres için 15 dakikada
  5 başarısız denemeden sonra girişler geçici olarak sınırlandırılır.
- Web arayüzünü ağa açarken HTTPS reverse proxy kullanın; HTTP üzerinden gönderilen
  giriş bilgileri ağda korunmaz.
- `SENTINEL_PASSWORD` Basic Auth ayarı kaldırıldı. Artık kullanıcı hesaplarını yerel
  `python3 -m web.auth` komutuyla yönetin.
- Farklı bir alan adıyla erişim için `SENTINEL_ALLOWED_HOSTS` değerini virgülle ayırarak girin.
- Kalıcı model dosyası pickle içermeyen `.npz` biçimindedir; değiştirilmiş bir dosya kod çalıştıramaz.
