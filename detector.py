from collections import defaultdict
from datetime import timedelta, datetime

# --- BRUTE FORCE TAKİP VERİLERİ ---
# (servis, ip) -> son zaman penceresindeki başarısız giriş zamanları listesi
attempts = defaultdict(list)

# Daha önce brute force alarmı verilmiş (servis, ip) çiftleri (aynı IP'ye tekrar alarm basmamak için)
flagged_ips = set()

# (servis, ip) -> tüm log boyunca toplam başarısız giriş denemesi sayısı
total_counts = defaultdict(int)

# --- GENEL İSTATİSTİKLER (SERVIS OZETI için) ---
service_counts = defaultdict(int)  # Her servisten kaç log analiz edildi
level_counts = defaultdict(int)    # (servis, seviye) -> adet (INFO, WARN, ERROR vb.)
event_counts = defaultdict(int)    # (servis, event) -> adet

# --- YETKİSİZ DİZİN ERİŞİMİ (FORBIDDEN ACCESS) TAKİP VERİLERİ ---
forbidden_counts = defaultdict(int)  # (servis, ip) -> yetkisiz erişim sayısı
forbidden_ips = set()                # Alarm verilmiş (servis, ip) çiftleri

# Brute force kuralları: 60 saniye içinde en az 5 başarısız deneme
THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)

# Brute force sayılan başarısız giriş olay adları
FAILED_EVENTS = {
    "failed_login",
    "authentication_failure",
    "authentication failure",
    "failed_authentication",
    "login_failed",
}

# Servis özetinde öne çıkarılan diğer güvenlik olayları
ALERT_EVENTS = {
    "forbidden_access",
    "hdfs_exception",
}


def detect_brute_force(service, ip, event, timestamp):
    # Sadece başarısız giriş olayları ve geçerli IP'ler için çalışır
    if event not in FAILED_EVENTS or not ip:
        return

    key = (service, ip)

    # Toplam sayacı artır ve mevcut zaman damgasını listeye ekle
    total_counts[key] += 1
    attempts[key].append(timestamp)

    # Kayan zaman penceresi: sadece son 60 saniye içindeki denemeleri tut
    attempts[key] = [
        t for t in attempts[key]
        if timedelta(0) <= timestamp - t <= TIME_WINDOW
    ]

    # Eşik (5 deneme) aşıldıysa ve bu (servis, ip) için henüz alarm verilmediyse alarm bas
    if len(attempts[key]) >= THRESHOLD:
        if key not in flagged_ips:
            flagged_ips.add(key)

            print(
                f"[ALARM] BRUTE FORCE | "
                f"Service: {service} | "
                f"IP: {ip} | "
                f"Attempts: {len(attempts[key])}"
            )


def detect_forbidden_access(service, ip, event, timestamp, message):
    # Brute force'tan bağımsız olarak Apache gibi servislerdeki yetkisiz dizin erişimlerini yakalar
    if event != "forbidden_access" or not ip:
        return

    key = (service, ip)
    forbidden_counts[key] += 1

    # Aynı (servis, ip) için ilk tespit anında bir kez alarm yazdır
    if key not in forbidden_ips:
        forbidden_ips.add(key)

        print(
            f"[ALARM] FORBIDDEN ACCESS | "
            f"Service: {service} | "
            f"IP: {ip} | "
            f"Time: {timestamp} | "
            f"Message: {message}"
        )


def analyze(log):
    # Boş kayıtları atla
    if not log:
        return

    service = log.get("service")
    ip = log.get("ip")
    event = log.get("event")
    level = log.get("level")
    timestamp = log.get("timestamp")
    message = log.get("message", "")

    # Servis adı veya geçerli datetime zaman damgası yoksa analiz etme
    if not service or not isinstance(timestamp, datetime):
        return

    # Genel servis ve seviye istatistiklerini güncelle
    service_counts[service] += 1

    if level:
        level_counts[(service, level.upper())] += 1

    # Event bilgisi olmayan loglarda saldırı kontrolüne girme
    if not event:
        return

    # Büyük/küçük harf farkından doğacak hataları önlemek için olayı küçük harfe çevir
    event_normalized = event.lower()
    event_counts[(service, event_normalized)] += 1

    # Her saldırı tipi için ayrı tespit fonksiyonunu çalıştır
    detect_brute_force(service, ip, event_normalized, timestamp)
    detect_forbidden_access(service, ip, event_normalized, timestamp, message)


def report():
    # 1. Bölüm: Tüm servislerin genel parse ve seviye/olay özeti
    print("\n========== SERVIS OZETI ==========")

    for service in sorted(service_counts):
        total = service_counts[service]
        warn_count = level_counts.get((service, "WARN"), 0) + level_counts.get((service, "WARNING"), 0)
        error_count = level_counts.get((service, "ERROR"), 0)
        # Sadece bu servise ait güvenlik olaylarını sözlük olarak filtrele
        security_events = {
            ev: count
            for (svc, ev), count in sorted(event_counts.items())
            if svc == service and ev in (FAILED_EVENTS | ALERT_EVENTS)
        }
        print(
            f"Service: {service:<6} | "
            f"Parsed: {total:<4} | "
            f"WARN/WARNING: {warn_count:<4} | "
            f"ERROR: {error_count:<4} | "
            f"Security Events: {security_events if security_events else 'Yok'}"
        )

    # 2. Bölüm: Brute force saldırısı raporu (tüm servisleri açıkça listeler)
    print("\n========== BRUTE FORCE RAPORU ==========")

    print(f"Supheli IP sayisi: {len(set(ip for _, ip in flagged_ips))}")

    for service in sorted(service_counts):
        service_flags = sorted(
            ip for svc, ip in flagged_ips if svc == service
        )
        if not service_flags:
            print(f"Service: {service} | Brute force tespit edilmedi")
            continue

        for ip in service_flags:
            print(
                f"Service: {service} | "
                f"IP: {ip} | "
                f"Total Attempts: {total_counts[(service, ip)]}"
            )

    print("========================================")

    # 3. Bölüm: Yetkisiz dizin erişimi (Forbidden Access) raporu
    print("\n========== FORBIDDEN ACCESS RAPORU ==========")

    print(f"Supheli IP sayisi: {len(set(ip for _, ip in forbidden_ips))}")

    if not forbidden_ips:
        print("Yetkisiz dizin erisimi tespit edilmedi")
    else:
        for service, ip in sorted(forbidden_ips):
            print(
                f"Service: {service} | "
                f"IP: {ip} | "
                f"Total Attempts: {forbidden_counts[(service, ip)]}"
            )

    print("=============================================")