# Projenin tüm ayarları bu dosyada toplanır; diğer modüller değerleri buradan alır.
import os
from pathlib import Path


# Bu dosyanın bulunduğu klasör, yani proje kökü. Diğer yollar buna göre kurulur;
# böylece program hangi klasörden çalıştırılırsa çalıştırılsın yollar doğru olur.
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = DATA_DIR / "logs"
MODEL_DIR = DATA_DIR / "models"
STATIC_DIR = BASE_DIR / "web" / "static"
BANS_FILE = DATA_DIR / "bans.json"
INCIDENTS_FILE = DATA_DIR / "incidents.json"
AUDIT_FILE = DATA_DIR / "audit.json"
FEEDBACK_FILE = DATA_DIR / "feedback.json"
MODEL_REGISTRY_FILE = DATA_DIR / "model_registry.json"

# Analiz edilecek kaynaklar: "panelde görünen ad": (log türü, dosya yolu).
# Log türü, parser/parser.py içindeki PARSERS sözlüğünün anahtarıdır.
LOG_FILES = {
    "OpenSSH": ("ssh", LOG_DIR / "OpenSSH_2k.log"),
    "Apache": ("apache", LOG_DIR / "Apache_2k.log"),
    "Linux": ("linux", LOG_DIR / "Linux_2k.log"),
    "HDFS": ("hdfs", LOG_DIR / "HDFS_2k.log"),
    "Windows": ("windows", LOG_DIR / "Windows_2k.log"),
    "Android": ("android", LOG_DIR / "Android_2k.log"),
    "BGL": ("bgl", LOG_DIR / "BGL_2k.log"),
}

# Syslog satırlarında yıl yazmaz. Yılı bilinen kaynaklar burada belirtilir;
# diğerleri için gelecekte kalmayan en yakın yıl seçilir.
# Linux_2k.log içindeki ftpd mesajları yılın 2005 olduğunu gösteriyor.
LOG_YEARS = {"linux": 2005}

# 127.0.0.1 yalnızca bu bilgisayardan erişim demektir.
HOST = os.environ.get("SENTINEL_HOST", "127.0.0.1")
PORT = int(os.environ.get("SENTINEL_PORT", "8080"))

# Panelin yanıt vereceği Host başlıkları (DNS rebinding koruması).
ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get("SENTINEL_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
    if host.strip()
]
# Tanımlanırsa panel HTTP Basic ile parola ister (kullanıcı adı serbesttir).
PANEL_PASSWORD = os.environ.get("SENTINEL_PASSWORD", "")
# Telemetry ingest writes are disabled until an API key is configured.
TELEMETRY_API_KEY = os.environ.get("SENTINEL_TELEMETRY_API_KEY", "")
