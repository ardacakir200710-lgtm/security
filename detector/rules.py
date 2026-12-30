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
