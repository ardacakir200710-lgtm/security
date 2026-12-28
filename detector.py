from collections import defaultdict
from datetime import timedelta, datetime

# Servis + IP bazında denemeleri tutar
attempts = defaultdict(list)

# Daha önce alarm verilen IP'ler
flagged_ips = set()

# Toplam başarısız denemeler
total_counts = defaultdict(int)

THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)


def analyze(log):

    service = log.get("service")
    ip = log.get("ip")
    event = log.get("event")

    # IP veya event yoksa işlem yapma
    if not ip or not event:
        return

    # Başarısız giriş kontrolü
    failed_events = [
        "failed_login",
        "authentication_failure",
        "authentication failure",
        "failed_authentication",
        "login_failed"
    ]

    if event not in failed_events:
        return

    timestamp = log.get("timestamp")

    if not isinstance(timestamp, datetime):
        return

    key = (service, ip)

    total_counts[key] += 1
    attempts[key].append(timestamp)

    # Son 60 saniyeyi tut
    attempts[key] = [
        t for t in attempts[key]
        if timedelta(0) <= timestamp - t <= TIME_WINDOW
    ]

    # Brute force kontrolü
    if len(attempts[key]) >= THRESHOLD:

        if key not in flagged_ips:

            flagged_ips.add(key)

            print(
                f"[ALARM] BRUTE FORCE | "
                f"Service: {service} | "
                f"IP: {ip} | "
                f"Attempts: {len(attempts[key])}"
            )


def report():

    print("\n========== BRUTE FORCE RAPORU ==========")

    print(f"Supheli IP sayisi: {len(set(ip for _, ip in flagged_ips))}")

    for service, ip in flagged_ips:

        print(
            f"Service: {service} | "
            f"IP: {ip} | "
            f"Total Attempts: {total_counts[(service, ip)]}"
        )

    print("========================================")