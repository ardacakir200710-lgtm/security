import sys

# Proje modüllerini içe aktar:
# - read_logs: log dosyalarını okur ve istenirse canlı takip eder
# - parser: ham log satırını düzenli bir sözlüğe (dict) çevirir
# - analyze / report: ayrıştırılmış logları analiz eder ve özet rapor basar
from detector import analyze, report
from log_reader import read_logs
from parser import parser

# Hangi servisin hangi log dosyasından okunacağını tanımlar
log_files = {
    "ssh": "logs/OpenSSH_2k.log",
    "apache": "logs/Apache_2k.log",
    "linux": "logs/Linux_2k.log",
    "hdfs": "logs/HDFS_2k.log"
}

# Komut satırında "--follow" veya "-f" verildiyse canlı takip modu açılır
follow_mode = "--follow" in sys.argv or "-f" in sys.argv

try:
    # Log satırlarını tek tek log_reader üzerinden al
    for log_type, line in read_logs(log_files, follow=follow_mode):
        # Satırı servis tipine göre ayrıştır (eşleşmezse None döner)
        parsed_log = parser(log_type, line)

        # Başarıyla ayrıştırılan logları güvenlik analizine gönder
        if parsed_log:
            analyze(parsed_log)
            #print(log_type, parsed_log)
        #else:
            #print(log_type, "Log ayrıştırılamadı")
except KeyboardInterrupt:
    # Canlı takip modunda Ctrl+C ile çıkılırsa program çökmeden rapora geçer
    print("\n[BILGI] Canli takip durduruldu.")

# Tüm analiz bittiğinde servis özeti ve saldırı raporlarını ekrana yazdır
report()