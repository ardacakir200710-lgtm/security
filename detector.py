import re
from collections import defaultdict
from datetime import datetime, timedelta

# Tarih, kullanıcı adı, IP ve port yakalayan Regex
pattern = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)"
)

attempts = defaultdict(list)       # IP -> [son 60 sn içindeki zaman damgaları]
total_counts = defaultdict(int)    # IP -> dosyadaki toplam başarısız deneme sayısı
flagged_ips = set()                # Zaten alarm üretilmiş IP'ler (tekilleştirme için)

THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)

with open("OpenSSH_2k.log", "r") as file:
    for line in file:
        match = pattern.search(line)
        if not match:
            continue

        time_str = match.group(1)
        ip = match.group(3)
        log_time = datetime.strptime(f"2026 {time_str}", "%Y %b %d %H:%M:%S")

        total_counts[ip] += 1
        attempts[ip].append(log_time)

        # 60 saniyeden eski kayıtları temizle
        attempts[ip] = [t for t in attempts[ip] if log_time - t <= TIME_WINDOW]

        # Eşik aşıldıysa VE bu IP daha önce flaglenmediyse alarm üret
        if len(attempts[ip]) >= THRESHOLD and ip not in flagged_ips:
            flagged_ips.add(ip)
            print(f"[ALARM] {log_time} | IP: {ip} -> 60 sn içinde {len(attempts[ip])} deneme (İlk tespit)")

# Özet Rapor
print("\n=== ÖZET RAPOR ===")
print(f"Tespit edilen benzersiz şüpheli IP sayısı: {len(flagged_ips)}")
for ip in sorted(flagged_ips, key=lambda x: total_counts[x], reverse=True):
    print(f"  • {ip:<16} | Toplam başarısız deneme: {total_counts[ip]}")