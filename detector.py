
from collections import defaultdict
from datetime import timedelta, datetime

# IP ve servis bazında deneme kayıtları
attempts = defaultdict(list)

# Daha önce alarm üretilen IP'ler
flagged_ips = set()

# Toplam başarısız giriş sayıları
total_counts = defaultdict(int)

THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)


# Brute force kontrolü
def analyze(log):

    service = log.get("service")
    ip = log.get("ip")
    event = log.get("event")
    timestamp = log.get("timestamp")

    # Gerekli bilgiler kontrol edilir
    if not ip or not event or not timestamp:
        return

    # Tarih kontrolü
    if not isinstance(timestamp, datetime):
        return

    # Başarısız giriş değilse işlem yapma
    if event != "failed_login":
        return

    # IP ve servise özel kayıt
    key = (service, ip)

    total_counts[key] += 1
    attempts[key].append(timestamp)

    # 60 saniyeden eski kayıtları temizle
    attempts[key] = [
        t for t in attempts[key]
        if timedelta(0) <= timestamp - t <= TIME_WINDOW
    ]

    # Brute force kontrolü
    if len(attempts[key]) >= THRESHOLD:

        if key not in flagged_ips:

            flagged_ips.add(key)

            print(
                f"\n[BRUTE FORCE DETECTED]"
                f"\nService: {service}"
                f"\nIP: {ip}"
                f"\nAttempts: {len(attempts[key])}"
                f"\nTime: {timestamp}"
            )


# Özet rapor
def report():

    print("\n========== BRUTE FORCE REPORT ==========")

    print(f"Detected services: {len(flagged_ips)}")

    unique_ips = set(ip for service, ip in flagged_ips)

    print(f"Unique suspicious IPs: {len(unique_ips)}")

    print("\nSuspicious IP list:")

    for service, ip in sorted(flagged_ips):

        key = (service, ip)

        print(
            f"Service: {service:<8} | "
            f"IP: {ip:<16} | "
            f"Total failed attempts: {total_counts[key]}"
        )

    print("========================================")
