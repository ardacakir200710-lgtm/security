# Projenin tüm ayarları bu dosyada toplanır; diğer modüller değerleri buradan alır.
import os
import platform
import secrets
import shutil
import time
from pathlib import Path


# Bu dosyanın bulunduğu klasör, yani proje kökü. Diğer yollar buna göre kurulur;
# böylece program hangi klasörden çalıştırılırsa çalıştırılsın yollar doğru olur.
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = DATA_DIR / "logs"
MODEL_DIR = DATA_DIR / "models"
MODEL_FILE = MODEL_DIR / "log_anomaly.npz"
STATIC_DIR = BASE_DIR / "web" / "static"
BANS_FILE = DATA_DIR / "bans.json"
INCIDENTS_FILE = DATA_DIR / "incidents.json"
AUDIT_FILE = DATA_DIR / "audit.json"
FEEDBACK_FILE = DATA_DIR / "feedback.json"
MODEL_REGISTRY_FILE = DATA_DIR / "model_registry.json"
TELEMETRY_DB_FILE = Path(os.environ.get(
    "SENTINEL_TELEMETRY_DB", DATA_DIR / "telemetry.sqlite3",
)).expanduser()
AUTH_DB_FILE = Path(os.environ.get(
    "SENTINEL_AUTH_DB", DATA_DIR / "auth.sqlite3",
)).expanduser()
AUTH_SECRET_FILE = Path(os.environ.get(
    "SENTINEL_AUTH_SECRET_FILE", DATA_DIR / ".auth_session_secret",
)).expanduser()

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

LOG_MODE = os.environ.get("SENTINEL_LOG_MODE", "simulated").strip().lower()
if LOG_MODE not in {"simulated", "system"}:
    raise ValueError("SENTINEL_LOG_MODE simulated veya system olmalıdır")

LIVE_LOG_DIR = Path(os.environ.get(
    "SENTINEL_LIVE_LOG_DIR", DATA_DIR / "live-logs",
)).expanduser()
SIMULATED_LOG_FILES = {
    "OpenSSH": ("ssh", LIVE_LOG_DIR / "openssh.log"),
    "Apache": ("apache", LIVE_LOG_DIR / "apache-access.log"),
    "Linux": ("linux", LIVE_LOG_DIR / "linux.log"),
    "HDFS": ("hdfs", LIVE_LOG_DIR / "hdfs.log"),
    "Windows": ("windows", LIVE_LOG_DIR / "windows.log"),
    "Android": ("android", LIVE_LOG_DIR / "android.log"),
    "BGL": ("bgl", LIVE_LOG_DIR / "bgl.log"),
    "auth.log": ("auth", LIVE_LOG_DIR / "auth.log"),
    "journald": ("journal", LIVE_LOG_DIR / "journald.log"),
}


def _configured_log_path(environment_name, candidates=()):
    configured = os.environ.get(environment_name)
    if configured:
        return Path(configured).expanduser()
    return next((path for path in candidates if path.is_file()), None)


def _system_log_files():
    sources = {}
    auth_path = _configured_log_path("SENTINEL_AUTH_LOG", (
        Path("/var/log/auth.log"), Path("/var/log/secure"),
    ))
    if auth_path is not None:
        sources["auth.log"] = ("auth", auth_path)

    configured_web_logs = [
        (label, _configured_log_path(environment_name))
        for label, environment_name in (
            ("Apache access", "SENTINEL_APACHE_ACCESS_LOG"),
            ("Nginx access", "SENTINEL_NGINX_ACCESS_LOG"),
        )
    ]
    configured_web_logs = [
        (label, path) for label, path in configured_web_logs if path is not None
    ]
    if configured_web_logs:
        seen_paths = set()
        for label, path in configured_web_logs:
            resolved_path = path.resolve()
            if resolved_path not in seen_paths:
                sources[label] = ("apache", path)
                seen_paths.add(resolved_path)
    else:
        for label, path in (
            ("Apache access", Path("/var/log/apache2/access.log")),
            ("Apache access", Path("/var/log/httpd/access_log")),
            ("Nginx access", Path("/var/log/nginx/access.log")),
        ):
            if path.is_file():
                sources[label] = ("apache", path)
                break

    seen_paths = {path.resolve() for _, path in sources.values()}
    optional_sources = (
        ("OpenSSH", "ssh", "SENTINEL_SSH_LOG"),
        ("Linux", "linux", "SENTINEL_LINUX_LOG"),
        ("HDFS", "hdfs", "SENTINEL_HDFS_LOG"),
        ("Windows", "windows", "SENTINEL_WINDOWS_LOG"),
        ("Android", "android", "SENTINEL_ANDROID_LOG"),
        ("BGL", "bgl", "SENTINEL_BGL_LOG"),
    )
    for label, log_type, environment_name in optional_sources:
        path = _configured_log_path(environment_name)
        if path is not None and path.resolve() not in seen_paths:
            sources[label] = (log_type, path)
            seen_paths.add(path.resolve())
    return sources


SYSTEM_LOG_FILES = _system_log_files()
LIVE_LOG_FILES = (
    SIMULATED_LOG_FILES if LOG_MODE == "simulated" else SYSTEM_LOG_FILES
)
JOURNALCTL_SETTING = os.environ.get("SENTINEL_JOURNALCTL", "auto").strip().lower()
if JOURNALCTL_SETTING not in {"auto", "1", "0"}:
    raise ValueError("SENTINEL_JOURNALCTL auto, 1 veya 0 olmalıdır")


def _journalctl_enabled():
    if (
        LOG_MODE != "system"
        or JOURNALCTL_SETTING == "0"
        or platform.system() != "Linux"
        or shutil.which("journalctl") is None
    ):
        return False
    if JOURNALCTL_SETTING == "1":
        return True
    return not any(
        kind in {"auth", "ssh", "linux"} and path.is_file()
        for kind, path in LIVE_LOG_FILES.values()
    )


JOURNALCTL_ENABLED = _journalctl_enabled()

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
# Loopback geliştirme varsayılanı HTTP'ye izin verir; ağ bind'i TLS çerezi gerektirir.
_loopback_hosts = {"127.0.0.1", "localhost", "::1", "[::1]"}
_secure_cookie_default = (
    HOST.strip().lower() not in _loopback_hosts
    or any(host.lower() not in _loopback_hosts for host in ALLOWED_HOSTS)
)
_secure_cookie_setting = os.environ.get(
    "SENTINEL_COOKIE_SECURE", "1" if _secure_cookie_default else "0",
).strip().lower()
if _secure_cookie_setting not in {"0", "1", "false", "true", "no", "yes", "off", "on"}:
    raise ValueError("SENTINEL_COOKIE_SECURE true veya false olmalıdır")
PANEL_COOKIE_SECURE = _secure_cookie_setting in {"1", "true", "yes", "on"}
if _secure_cookie_default and not PANEL_COOKIE_SECURE:
    raise ValueError("Non-loopback panel hosts require SENTINEL_COOKIE_SECURE=1")
TELEMETRY_API_KEY_FILE = DATA_DIR / ".telemetry_api_key"


def load_or_create_telemetry_api_key(path, configured_key=""):
    if configured_key:
        return configured_key

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.is_symlink():
            raise RuntimeError(f"Telemetri API anahtarı dosyası sembolik bağlantı olamaz: {path}")
        for _ in range(50):
            key = path.read_text(encoding="utf-8").strip()
            if key:
                if os.name == "posix":
                    os.chmod(path, 0o600)
                return key
            time.sleep(0.02)
        raise RuntimeError(f"Telemetri API anahtarı dosyası boş: {path}")

    key = secrets.token_urlsafe(32)
    with os.fdopen(descriptor, "w", encoding="utf-8") as key_file:
        key_file.write(key + "\n")
        key_file.flush()
        os.fsync(key_file.fileno())
    return key


TELEMETRY_API_KEY = load_or_create_telemetry_api_key(
    TELEMETRY_API_KEY_FILE,
    os.environ.get("SENTINEL_TELEMETRY_API_KEY", ""),
)
