"""Ayrıştırılmış log kayıtları üzerinde çalışan kural tabanlı tespitler."""

from bisect import bisect_left, bisect_right, insort
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

# Aynı adresten 60 saniye içinde 5 başarısız giriş brute-force sayılır.
THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)

# Brute-force sayımına giren başarısız girişler.
FAILED_EVENTS = frozenset({"failed_login", "authentication_failure"})
# Tek başına raporlanan diğer şüpheli olaylar.
ALERT_EVENTS = frozenset({
    "android_error",
    "android_fatal",
    "android_warning",
    "bgl_error",
    "bgl_fatal",
    "bgl_hardware_event",
    "bgl_warning",
    "forbidden_access",
    "hdfs_exception",
    "http_unauthorized",
    "http_internal_error",
    "http_unavailable",
    "invalid_user",
    "pam_authentication_failures",
    "possible_break_in",
    "process_crash",
    "out_of_memory",
    "windows_failure",
    "windows_error",
    "windows_access_denied",
    "windows_audit_failure",
})


def is_suspicious(event: Optional[str]) -> bool:
    return event in FAILED_EVENTS or event in ALERT_EVENTS


def detect_ssh_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in FAILED_EVENTS:
        return "credential_attack"
    if event == "invalid_user":
        return "account_enumeration"
    if event == "possible_break_in":
        return "reconnaissance"
    return None


def detect_apache_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in {"http_unauthorized", "forbidden_access"}:
        return "unauthorized_access"
    if event in {"http_unavailable", "http_internal_error"}:
        return "denial_of_service"
    return None


def detect_linux_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in FAILED_EVENTS:
        return "credential_attack"
    if event == "possible_break_in":
        return "reconnaissance"
    if event in {"process_crash", "out_of_memory"}:
        return "availability_attack"
    if event == "sudo_command":
        return "privilege_escalation"
    return None


def detect_hdfs_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event == "hdfs_exception":
        return "distributed_service_disruption"
    if event in {"block_deleted", "block_transfer"}:
        return "data_integrity_attack"
    return None


def detect_windows_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in {"windows_audit_failure", "windows_failure"}:
        return "authentication_attack"
    if event == "windows_access_denied":
        return "unauthorized_access"
    if event in {"windows_error", "windows_warning"}:
        return "system_compromise_attempt"
    return None


def detect_android_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    message = str(log.get("message") or "").lower()
    if "permission denied" in message or "security exception" in message:
        return "unauthorized_access"
    if event == "android_fatal":
        return "application_disruption"
    if event == "android_error":
        return "application_compromise_attempt"
    return None


def detect_bgl_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event == "bgl_hardware_event":
        return "hardware_integrity_attack"
    if event in {"bgl_fatal", "bgl_error"}:
        return "system_disruption"
    return None


ATTACK_DETECTORS = {
    "ssh": detect_ssh_attack,
    "apache": detect_apache_attack,
    "linux": detect_linux_attack,
    "hdfs": detect_hdfs_attack,
    "windows": detect_windows_attack,
    "android": detect_android_attack,
    "bgl": detect_bgl_attack,
}


def detect_attack(log: Mapping[str, Any]) -> Optional[str]:
    """Log türüne göre saldırı türünü döndürür; tür bilinmiyorsa None döndürür."""
    detector = ATTACK_DETECTORS.get(str(log.get("service") or "").lower())
    return detector(log) if detector else None


def _to_naive_utc(timestamp: datetime) -> datetime:
    """Zaman damgasını UTC'ye alıp saat dilimi bilgisini kaldırır."""
    # Saat dilimi bilgisi olan ve olmayan tarihler Python'da karşılaştırılamaz;
    # bu yüzden hepsi aynı biçime getirilir.
    if timestamp.tzinfo is None:
        return timestamp
    return timestamp.astimezone(timezone.utc).replace(tzinfo=None)


class Detector:
    """Tek bir analiz çalışmasının sayaçlarını ve brute-force alarmlarını tutar."""

    def __init__(self, threshold: int = THRESHOLD, window: timedelta = TIME_WINDOW):
        self.threshold = threshold
        self.window = window
        # Counter, olmayan anahtar için 0 döndüren bir sayaç sözlüğüdür.
        self.level_counts = Counter()
        self.event_counts = Counter()
        # (servis, kaynak) -> alarm; kaynak bir IP ya da DNS adıdır.
        self.brute_force_alarms = {}
        self.attack_types = Counter()
        # (servis, kaynak) -> son denemelerin zamana göre sıralı listesi.
        self._attempts = defaultdict(list)

    def analyze(self, log: Mapping[str, Any]) -> None:
        """Bir log kaydını sayaçlara ve tespit kurallarına aktarır."""
        level, event = log.get("level"), log.get("event")
        if level:
            self.level_counts[level] += 1
        if not event:
            return
        # "message repeated 5 times" satırı tek satır olsa da 5 olay sayılır.
        repeat = log.get("repeat", 1)
        self.event_counts[event] += repeat
        attack_type = detect_attack(log)
        if attack_type:
            self.attack_types[attack_type] += repeat

        # IP yoksa alan adı kullanılır; ikisi de yoksa denemeleri kime yazacağımız bilinmez.
        source = log.get("ip") or log.get("remote_host")
        if event in FAILED_EVENTS and source:
            self._record_failed_login(log["service"], source, log["timestamp"], repeat)

    def _record_failed_login(self, service: str, source: str, timestamp: datetime, repeat: int) -> None:
        """Kayan pencere: her denemede, o ana kadarki son 60 saniyenin denemelerini sayar."""
        key = (service, source)
        timestamp = _to_naive_utc(timestamp)
        attempts = self._attempts[key]
        for _ in range(repeat):
            # insort, listeyi sıralı tutarak ekler.
            insort(attempts, timestamp)

        # Pencereden çıkan denemeler silinir; listede kalanların hepsi pencere
        # başlangıcından sonradır. Satırlar sırasız gelebileceği için bu
        # denemeden daha yeni olanlar sayıma katılmaz.
        del attempts[:bisect_left(attempts, timestamp - self.window)]
        count = bisect_right(attempts, timestamp)
        if count < self.threshold:
            return

        # setdefault: bu adres için alarm yoksa oluşturur, varsa mevcut olanı döndürür.
        alarm = self.brute_force_alarms.setdefault(key, {
            "severity": "critical",
            "first_seen": timestamp,
            "attempts": 0,
        })
        # Alarmda, pencerede görülen en yüksek deneme sayısı tutulur.
        alarm["attempts"] = max(alarm["attempts"], count)
