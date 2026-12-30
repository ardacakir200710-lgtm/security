from bisect import bisect_left, bisect_right, insort
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any, Iterable, List, Mapping, Optional

attempts = defaultdict(list)
flagged_ips = set()
total_counts = defaultdict(int)
service_counts = defaultdict(int)
level_counts = defaultdict(int)
event_counts = defaultdict(int)
forbidden_counts = defaultdict(int)
forbidden_ips = set()
alarm_records = []

THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)
FAILED_EVENTS = {
    "failed_login",
    "authentication_failure",
    "authentication failure",
    "failed_authentication",
    "login_failed",
}
ALERT_EVENTS = {
    "forbidden_access",
    "hdfs_exception",
    "http_unauthorized",
    "http_internal_error",
    "http_unavailable",
    "invalid_user",
    "pam_authentication_failures",
    "process_crash",
    "out_of_memory",
    "windows_failure",
    "windows_error",
    "windows_access_denied",
    "windows_audit_failure",
    "windows_operation_failed",
}


def reset_analysis_state() -> None:
    """Analiz sırasında biriken sayaçları, IP kümelerini ve alarmları sıfırlar."""
    attempts.clear()
    flagged_ips.clear()
    total_counts.clear()
    service_counts.clear()
    level_counts.clear()
    event_counts.clear()
    forbidden_counts.clear()
    forbidden_ips.clear()
    alarm_records.clear()


def _normalize_ip(ip: object) -> Optional[str]:
    """IPv4/IPv6 adresini standart metne çevirir; geçersiz girdide None döndürür."""
    if not isinstance(ip, str) or not ip.strip():
        return None
    try:
        return str(ip_address(ip.strip()))
    except ValueError:
        return None


def _normalize_timestamp(timestamp: datetime) -> datetime:
    """Zaman damgasını UTC'ye alıp saat dilimi bilgisini kaldırır."""
    if timestamp.tzinfo is None:
        return timestamp
    return timestamp.astimezone(timezone.utc).replace(tzinfo=None)


def detect_brute_force(service, ip, event, timestamp) -> bool:
    """Başarisiz girişleri 60 saniyelik pencerede sayip eşik aşimini bir kez bildirir."""
    normalized_event = event.strip().casefold() if isinstance(event, str) else ""
    normalized_ip = _normalize_ip(ip)
    if (
        normalized_event not in FAILED_EVENTS
        or not isinstance(service, str)
        or not service.strip()
        or normalized_ip is None
        or not isinstance(timestamp, datetime)
    ):
        return False

    normalized_timestamp = _normalize_timestamp(timestamp)
    key = (service.strip(), normalized_ip)
    insort(attempts[key], normalized_timestamp)

    # Pencere dışındaki eski girişleri silerek sayımı yalnızca son 60 saniyede tut.
    cutoff = normalized_timestamp - TIME_WINDOW
    old_attempt_count = bisect_left(attempts[key], cutoff)
    if old_attempt_count:
        del attempts[key][:old_attempt_count]

    # sliding window kodu - mantigini anlamadim.
    window_start_index = bisect_left(attempts[key], normalized_timestamp - TIME_WINDOW)
    window_end_index = bisect_right(attempts[key], normalized_timestamp)
    window_attempts = attempts[key][window_start_index:window_end_index]
    total_counts[key] += 1


    if len(window_attempts) < THRESHOLD or key in flagged_ips:
        return False

    # eger yukaridaki kosul saglanmadiysa demekki bruteforce girisimi olmus olabilir.
    flagged_ips.add(key)

    alarm_records.append({
        "type": "BRUTE_FORCE",
        "severity": "critical",
        "service": key[0],
        "ip": key[1],
        "attempts": len(window_attempts),
        "timestamp": normalized_timestamp.isoformat(sep=" "),
    })
    return True


def detect_forbidden_access(
    service: str,
    ip: Optional[str],
    event: str,
    timestamp: datetime,
    message: str,
) -> None:
    """Yasak erişim sayacını artırır ve aynı servis/IP için ilk alarmı kaydeder."""
    if event != "forbidden_access" or not ip:
        return
    key = (service, ip)
    forbidden_counts[key] += 1
    if key not in forbidden_ips:
        forbidden_ips.add(key)
        alarm_records.append({
            "type": "FORBIDDEN_ACCESS",
            "severity": "high",
            "service": service,
            "ip": ip,
            "timestamp": timestamp.isoformat(sep=" "),
            "message": message,
        })


def analyze(log: Mapping[str, Any]) -> None:
    """Tek bir ayriştirilmiş log kaydini sayaçlara ve tespit kurallarina aktarir."""
    if not log:
        return
    #degerleri dict ten aliyoruz
    service = log.get("service")
    ip = log.get("ip")
    event = log.get("event")
    level = log.get("level")
    timestamp = log.get("timestamp")
    message = log.get("message", "")

    if not service or not isinstance(timestamp, datetime):
        return
    service_counts[service] += 1
    if level:
        level_counts[(service, level.upper())] += 1
    if not event:
        return
    
    event_normalized = event.lower()
    event_counts[(service, event_normalized)] += 1

    # Tespit kurallarını çağırıyoruz
    detect_brute_force(service, ip, event_normalized, timestamp)
    detect_forbidden_access(service, ip, event_normalized, timestamp, message)


#parametre olarak iterable bir log listesi alıyor ve her 
# bir log kaydını analyze fonksiyonuna gönderiyor. analyze fonksiyonu 
# None döndürdüğü için, analyze fonksiyonundan None olmayan 
# log kayıtlarını results listesine ekliyor ve sonunda bu listeyi döndürüyor.
def analyze_many(logs: Iterable[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    """Kayıtları sırayla analiz eder; analyze() None döndürdüğü için liste boş kalır."""
    results = []
    # analyze fornksiyonu kendi içinde kural fonksiyonlarını çağırıyor ve eğer 
    # tetiklenirse return ediyorlar dolayisi ile analyze fonksiyonu deger döndürüyor.
    # eğer zaten bu iki yukarıdaki iki fonksiyon döndürmezse None oluyor
    # burada da bunun kontrolünü yapıyoruz ve None olmayanları results listesine ekliyoruz.
    for log in logs:
        if analyze(log) is not None:
            results.append(log)
    return results
