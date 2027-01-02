"""Ayrıştırılmış log kayıtları üzerinde çalışan kural tabanlı tespitler."""

from bisect import bisect_left, bisect_right, insort
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Mapping, Optional
from urllib.parse import unquote_plus

from ip_utils import normalize_ip

# Aynı adresten 60 saniye içinde 5 başarısız giriş brute-force sayılır.
THRESHOLD = 5
TIME_WINDOW = timedelta(seconds=60)
# 60 saniyelik eşiğin altında kalan, saatlere yayılmış denemeler ve kullanıcı adı taraması.
# Aynı sürede başarılı giriş de yapan adres, parolasını yanlış yazan gerçek kullanıcı sayılır.
LOGIN_HISTORY_WINDOW = timedelta(hours=24)
SLOW_BRUTE_FORCE_THRESHOLD = 10
ACCOUNT_ENUMERATION_THRESHOLD = 3
# Adres başına saklanan en fazla deneme ve kullanıcı adı.
MAX_LOGIN_HISTORY = 1000
HTTP_AUTH_THRESHOLD = 10
HTTP_SCAN_THRESHOLD = 20
HTTP_SCAN_WINDOW = timedelta(minutes=5)
HTTP_RATE_THRESHOLD = 120
HTTP_DDOS_THRESHOLD = 600
HTTP_DDOS_SOURCE_THRESHOLD = 10
HTTP_DDOS_MIN_SOURCE_REQUESTS = 10
HTTP_SERVER_ERROR_THRESHOLD = 20
HDFS_WARNING_THRESHOLD = 5
NETWORK_CONNECTION_THRESHOLD = 100
# Hedef bilgisi olan kayıtlarda tarama sayılması için gereken farklı hedef (adres, port) sayısı.
NETWORK_SCAN_TARGET_THRESHOLD = 20
FILE_CHANGE_THRESHOLD = 30
LARGE_EGRESS_BYTES = 100 * 1024 * 1024
CORRELATION_WINDOW = timedelta(minutes=1)
EGRESS_WINDOW = timedelta(minutes=5)
WEB_ATTACK_PATTERN = re.compile(
    # "select ... from" düz metinde de geçer; SQL'e özgü bir sütun ifadesi ya da kaçış aranır.
    r"(?:\bunion\s+(?:all\s+)?select\b|"
    r"\bselect\s+(?:\*|[\w.]+\s*\(|[\w.]+(?:\s*,\s*[\w.]+)+).{0,40}\bfrom\b|"
    r"['\";(]\s*select\b.{1,60}\bfrom\b|"
    r"<\s*script\b|javascript\s*:|(?:\.\./|%2e%2e%2f))",
    re.IGNORECASE,
)

# Brute-force sayımına giren başarısız girişler.
FAILED_EVENTS = frozenset({"failed_login", "authentication_failure"})
LOGIN_HISTORY_EVENTS = FAILED_EVENTS | {"invalid_user", "authentication_success"}
# Doğrudan saldırgan adresi gösteren kurallar; bu bulgular ban önerisi üretir.
BAN_EVENTS = frozenset({"BRUTE_FORCE", "slow_brute_force", "account_enumeration"})
# Ters DNS uyuşmazlığını aktif keşif göstergesine çeviren, aynı IP'den gelen SSH olayları.
SSH_SERVICES = frozenset({"ssh", "linux", "journal"})
SSH_SUSPICIOUS_EVENTS = FAILED_EVENTS | {"invalid_user", "pam_authentication_failures"}
# Tek başına raporlanan diğer şüpheli olaylar. Tekil 401/403/5xx yanıtları, ters DNS
# uyuşmazlığı ve bilgi/uyarı düzeyindeki işletim mesajları olağandır; burada yer almaz,
# gerekiyorsa _apply_additional_rules içindeki yoğunluk kurallarıyla değerlendirilir.
ALERT_EVENTS = frozenset({
    "android_access_denied",
    "android_error",
    "android_fatal",
    "bgl_error",
    "bgl_fatal",
    "bgl_hardware_event",
    "bgl_warning",
    "hdfs_exception",
    "invalid_user",
    "pam_authentication_failures",
    "process_crash",
    "out_of_memory",
    "windows_error",
    "windows_access_denied",
    "windows_audit_failure",
    "http_exploit_attempt",
    "http_flood",
    "possible_ddos",
    "network_scan",
    "possible_command_and_control",
    "possible_data_exfiltration",
    "possible_ransomware",
})


def is_suspicious(event: Optional[str]) -> bool:
    return event in FAILED_EVENTS or event in ALERT_EVENTS


def detect_ssh_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in FAILED_EVENTS:
        return "credential_attack"
    if event == "invalid_user":
        return "account_enumeration"
    return None


def detect_apache_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in {"http_unauthorized", "forbidden_access"}:
        return "unauthorized_access"
    return None


def detect_linux_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event in FAILED_EVENTS:
        return "credential_attack"
    if event == "invalid_user":
        return "account_enumeration"
    if event in {"process_crash", "out_of_memory"}:
        return "availability_attack"
    return None


def detect_hdfs_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event == "hdfs_exception":
        return "distributed_service_disruption"
    return None


def detect_windows_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event == "windows_audit_failure":
        return "authentication_attack"
    if event == "windows_access_denied":
        return "unauthorized_access"
    return None


def detect_android_attack(log: Mapping[str, Any]) -> Optional[str]:
    event = log.get("event")
    if event == "android_access_denied":
        return "unauthorized_access"
    if event == "android_fatal":
        return "application_disruption"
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
    "auth": detect_linux_attack,
    "journal": detect_linux_attack,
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

    def __init__(
        self,
        threshold: int = THRESHOLD,
        window: timedelta = TIME_WINDOW,
        state_limit: int = 10000,
    ):
        self.threshold = threshold
        self.window = window
        self.state_limit = max(1, state_limit)
        self.reset_analysis_state()

    def reset_analysis_state(self) -> None:
        """Tüm sayaçları, alarmları ve korelasyon pencerelerini sıfırlar."""
        # Counter, olmayan anahtar için 0 döndüren bir sayaç sözlüğüdür.
        self.level_counts = Counter()
        self.event_counts = Counter()
        # (servis, kaynak) -> alarm; kaynak bir IP ya da DNS adıdır.
        self.brute_force_alarms = OrderedDict()
        self.attack_types = Counter()
        self.rule_alerts = []
        # Son analyze() çağrısında tetiklenen (yeni ya da tekrarlayan) kural uyarıları.
        self.triggered_rules = []
        self._rule_alert_index = {}
        self._rule_windows = OrderedDict()
        # (servis, kaynak) -> son denemelerin zamana göre sıralı listesi.
        self._attempts = OrderedDict()
        # IP -> ters DNS ve şüpheli SSH olaylarının zamana göre sıralı listeleri.
        self._ssh_signals = OrderedDict()
        # Son 24 saatin giriş geçmişi. Diğer kuralların anahtarları bu uzun pencereyi
        # bellekten atmasın diye ayrı tutulur.
        self._login_failures = OrderedDict()
        self._login_names = OrderedDict()
        self._login_successes = OrderedDict()

    def analyze(self, log: Mapping[str, Any]) -> None:
        """Bir log kaydını sayaçlara ve tespit kurallarına aktarır."""
        self.triggered_rules = []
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
        self._apply_additional_rules(log)
        self._correlate_reverse_dns(log)

        # IP yoksa alan adı kullanılır; ikisi de yoksa denemeleri kime yazacağımız bilinmez.
        source = log.get("ip") or log.get("remote_host")
        if event in FAILED_EVENTS and source:
            self._record_failed_login(log["service"], source, log["timestamp"], repeat)
        self._apply_login_history_rules(log, source)

    def _login_state(self, states, key, default):
        if key not in states:
            if len(states) >= self.state_limit:
                states.popitem(last=False)
            states[key] = default
        states.move_to_end(key)
        return states[key]

    def remember_login(self, log: Mapping[str, Any]) -> None:
        """Giriş olayını geçmişe ekler, uyarı üretmez; yeniden başlatmada geçmişi kurmak için de kullanılır."""
        event, timestamp = log.get("event"), log.get("timestamp")
        source = log.get("ip") or log.get("remote_host")
        if event not in LOGIN_HISTORY_EVENTS or not source or not isinstance(timestamp, datetime):
            return
        timestamp = _to_naive_utc(timestamp)
        key = (log.get("service"), source)
        if event == "authentication_success":
            # Başarı servisten bağımsızdır: aynı giriş auth.log ve journald'da ayrı görünebilir.
            success = self._login_state(self._login_successes, source, [timestamp])
            success[0] = max(success[0], timestamp)
            return
        if event == "invalid_user":
            names = self._login_state(self._login_names, key, {})
            name = str(log.get("username") or "").lower()
            if name:
                names[name] = max(names.get(name, timestamp), timestamp)
                if len(names) > MAX_LOGIN_HISTORY:
                    del names[min(names, key=names.get)]
            return
        failures = self._login_state(self._login_failures, key, [])
        for _ in range(min(MAX_LOGIN_HISTORY, max(1, int(log.get("repeat") or 1)))):
            insort(failures, timestamp)
        del failures[:bisect_left(failures, timestamp - LOGIN_HISTORY_WINDOW)]
        del failures[:-MAX_LOGIN_HISTORY]

    def _apply_login_history_rules(self, log, source):
        self.remember_login(log)
        event, timestamp = log.get("event"), log.get("timestamp")
        if (
            not source or not isinstance(timestamp, datetime)
            or event not in LOGIN_HISTORY_EVENTS or event == "authentication_success"
        ):
            return
        timestamp = _to_naive_utc(timestamp)
        since = timestamp - LOGIN_HISTORY_WINDOW
        if self._login_successes.get(source, [datetime.min])[0] >= since:
            return
        key = (log.get("service"), source)
        if event == "invalid_user":
            count = sum(since <= seen <= timestamp for seen in self._login_names[key].values())
            if count >= ACCOUNT_ENUMERATION_THRESHOLD:
                self._emit_rule(
                    "account_enumeration", "account_enumeration", log, key, count,
                    f"24 saatte {count} farklı geçersiz kullanıcı adı denendi, başarılı giriş yok",
                    "medium", 55,
                )
        # Hızlı brute-force zaten daha yüksek önemle bildirilir.
        elif key not in self.brute_force_alarms:
            count = bisect_right(self._login_failures[key], timestamp)
            if count >= SLOW_BRUTE_FORCE_THRESHOLD:
                self._emit_rule(
                    "slow_brute_force", "slow_brute_force", log, key, count,
                    f"24 saatte {count} başarısız giriş, başarılı giriş yok",
                    "high", 70,
                )

    def _correlate_reverse_dns(self, log: Mapping[str, Any]) -> None:
        """Ters DNS uyuşmazlığını, ancak aynı IP pencere içinde şüpheli SSH olayı da ürettiyse bildirir."""
        event = log.get("event")
        if event == "reverse_dns_mismatch":
            kind, other = "dns", "auth"
        elif event in SSH_SUSPICIOUS_EVENTS and log.get("service") in SSH_SERVICES:
            kind, other = "auth", "dns"
        else:
            return
        ip = normalize_ip(log.get("ip"))
        timestamp = log.get("timestamp")
        if ip is None or not isinstance(timestamp, datetime):
            return
        timestamp = _to_naive_utc(timestamp)
        if ip not in self._ssh_signals:
            if len(self._ssh_signals) >= self.state_limit:
                self._ssh_signals.popitem(last=False)
            self._ssh_signals[ip] = {"dns": [], "auth": []}
        signals = self._ssh_signals[ip]
        self._ssh_signals.move_to_end(ip)
        insort(signals[kind], timestamp)
        for records in signals.values():
            del records[:bisect_left(records, timestamp - self.window)]
            if len(records) > self.state_limit:
                del records[:len(records) - self.state_limit]

        # Satırlar sırasız gelebilir; bu yüzden pencereye iki yönde de bakılır.
        related = signals[other]
        nearby = bisect_right(related, timestamp + self.window) - bisect_left(related, timestamp - self.window)
        if nearby:
            self._emit_rule(
                "ssh_reverse_dns", "ssh_reconnaissance", log, ip, nearby + 1,
                f"Ters DNS uyuşmazlığı ve şüpheli SSH denemesi {int(self.window.total_seconds())} sn içinde "
                "aynı IP'den geldi. DNS uyarısı tek başına sızma kanıtı değildir.",
                "low", 25,
            )

    def _record_failed_login(self, service: str, source: str, timestamp: datetime, repeat: int) -> None:
        """Kayan pencere: her denemede, o ana kadarki son 60 saniyenin denemelerini sayar."""
        key = (service, source)
        timestamp = _to_naive_utc(timestamp)
        if key not in self._attempts:
            if len(self._attempts) >= self.state_limit:
                self._attempts.popitem(last=False)
            self._attempts[key] = []
        attempts = self._attempts[key]
        self._attempts.move_to_end(key)
        for _ in range(repeat):
            # insort, listeyi sıralı tutarak ekler.
            insort(attempts, timestamp)

        # Pencereden çıkan denemeler silinir; listede kalanların hepsi pencere
        # başlangıcından sonradır. Satırlar sırasız gelebileceği için bu
        # denemeden daha yeni olanlar sayıma katılmaz.
        del attempts[:bisect_left(attempts, timestamp - self.window)]
        if len(attempts) > self.state_limit:
            del attempts[:len(attempts) - self.state_limit]
        count = bisect_right(attempts, timestamp)
        if count < self.threshold:
            return

        # setdefault: bu adres için alarm yoksa oluşturur, varsa mevcut olanı döndürür.
        if key not in self.brute_force_alarms:
            if len(self.brute_force_alarms) >= self.state_limit:
                self.brute_force_alarms.popitem(last=False)
            self.brute_force_alarms[key] = {
                "severity": "critical",
                "first_seen": timestamp,
                "attempts": 0,
            }
        alarm = self.brute_force_alarms[key]
        self.brute_force_alarms.move_to_end(key)
        # Alarmda, pencerede görülen en yüksek deneme sayısı tutulur.
        alarm["attempts"] = max(alarm["attempts"], count)

    def _window_records(self, rule, key, timestamp, window, value=1, copies=1):
        state_key = (rule, key)
        if state_key not in self._rule_windows:
            if len(self._rule_windows) >= self.state_limit:
                self._rule_windows.popitem(last=False)
            self._rule_windows[state_key] = []
        records = self._rule_windows[state_key]
        self._rule_windows.move_to_end(state_key)
        timestamp = _to_naive_utc(timestamp)
        record = (timestamp, value)
        position = bisect_right(records, record)
        records[position:position] = [record] * min(
            self.state_limit, max(1, copies),
        )
        if len(records) > self.state_limit:
            del records[:len(records) - self.state_limit]
        cutoff = timestamp - window
        first_in_window = bisect_left(records, (cutoff,))
        del records[:first_in_window]
        return [record for record in records if record[0] <= timestamp]

    def _emit_rule(self, rule, attack_type, log, key, count, message, severity, score):
        alert_key = (rule, key)
        alert = self._rule_alert_index.get(alert_key)
        if alert is None:
            from .mitre import mitre_for_event

            if len(self._rule_alert_index) >= self.state_limit:
                oldest_key = next(iter(self._rule_alert_index))
                oldest_alert = self._rule_alert_index.pop(oldest_key)
                self.rule_alerts.remove(oldest_alert)
            alert = {
                "type": attack_type,
                "severity": severity,
                "risk_score": score,
                "mitre": mitre_for_event(attack_type),
                "source": log.get("source_title") or log.get("service"),
                "service": log.get("service"),
                "ip": log.get("ip"),
                "remote_host": log.get("remote_host") or log.get("host"),
                "count": count,
                "timestamp": _to_naive_utc(log["timestamp"]).isoformat(sep=" ", timespec="seconds"),
                "message": message,
            }
            self._rule_alert_index[alert_key] = alert
            self.rule_alerts.append(alert)
            self.attack_types[attack_type] += 1
        else:
            alert["count"] = max(alert["count"], count)
            alert["timestamp"] = _to_naive_utc(log["timestamp"]).isoformat(
                sep=" ", timespec="seconds"
            )
            alert["message"] = message
        self.triggered_rules.append(alert)

    def _apply_additional_rules(self, log):
        timestamp = log.get("timestamp")
        if not isinstance(timestamp, datetime):
            return
        timestamp = _to_naive_utc(timestamp)
        event = str(log.get("event") or "")
        source = log.get("ip") or log.get("remote_host")
        uri = str(log.get("request_uri") or "")
        target = (
            log.get("host") or log.get("source_title")
            or log.get("service") or "unknown target"
        )
        try:
            repeat = max(1, int(log.get("repeat") or 1))
        except (TypeError, ValueError):
            repeat = 1

        if event in {"http_unauthorized", "forbidden_access"} and source:
            records = self._window_records(
                "http_auth", (target, source), timestamp, HTTP_SCAN_WINDOW, copies=repeat
            )
            if len(records) >= HTTP_AUTH_THRESHOLD:
                self._emit_rule(
                    "http_auth", "credential_attack", log, source, len(records),
                    f"5 dakikada {len(records)} adet HTTP 401/403 yanıtı",
                    "high", 75,
                )

        if event == "http_not_found" and source and uri:
            records = self._window_records(
                "http_404", (target, source), timestamp, HTTP_SCAN_WINDOW, uri
            )
            paths = {value for _, value in records}
            if len(paths) >= HTTP_SCAN_THRESHOLD:
                self._emit_rule(
                    "http_404", "web_scanning", log, source, len(paths),
                    f"5 dakikada {len(paths)} farklı URI için HTTP 404",
                    "medium", 60,
                )

        # Tek bir 5xx olağan bir hatadır; yığılma hizmet sorununa işaret eder.
        if event in {"http_internal_error", "http_unavailable"}:
            records = self._window_records(
                "http_5xx", target, timestamp, HTTP_SCAN_WINDOW, copies=repeat
            )
            if len(records) >= HTTP_SERVER_ERROR_THRESHOLD:
                self._emit_rule(
                    "http_5xx", "http_server_errors",
                    {**log, "ip": None, "remote_host": target}, target, len(records),
                    f"5 dakikada {len(records)} adet HTTP 5xx yanıtı", "medium", 45,
                )

        if event == "hdfs_warning" and source:
            records = self._window_records(
                "hdfs_warning", source, timestamp, HTTP_SCAN_WINDOW, copies=repeat
            )
            if len(records) >= HDFS_WARNING_THRESHOLD:
                self._emit_rule(
                    "hdfs_warning", "hdfs_exception", log, source, len(records),
                    f"5 dakikada aynı düğümde {len(records)} blok aktarım hatası", "medium", 45,
                )

        decoded_uri = unquote_plus(uri)
        if event == "http_exploit_attempt" or (
            uri and WEB_ATTACK_PATTERN.search(decoded_uri)
        ):
            self._emit_rule(
                "web_payload", "web_exploit_attempt", log,
                source or uri or log.get("host") or timestamp.isoformat(), 1,
                "WAF olayı veya URI'de SQLi/XSS/path traversal imzası",
                "high", 80,
            )

        if event == "process_network_connection" and (
            log.get("destination_known") is False
            or str(log.get("destination_reputation") or "").lower() == "malicious"
        ):
            process = log.get("process_name") or log.get("process") or "unknown process"
            destination = (
                log.get("destination_ip") or log.get("destination_host")
                or log.get("remote_host") or "unknown destination"
            )
            # Bilinmeyen hedef tek başına C2 kanıtı değildir; yalnızca zararlı itibar yüksek sayılır.
            malicious = str(log.get("destination_reputation") or "").lower() == "malicious"
            self._emit_rule(
                "process_network_malicious" if malicious else "process_network_unknown",
                "possible_command_and_control", log,
                (log.get("host"), process, destination), 1,
                f"{'Zararlı' if malicious else 'Bilinmeyen'} hedefe süreç bağlantısı: {process} -> {destination}",
                "high" if malicious else "low", 75 if malicious else 25,
            )

        if event == "network_egress" and log.get("bytes_sent") is not None:
            try:
                bytes_sent = max(0, int(log["bytes_sent"]))
            except (TypeError, ValueError):
                bytes_sent = 0
            host = log.get("host") or source or "unknown host"
            records = self._window_records(
                "egress", host, timestamp, EGRESS_WINDOW, bytes_sent
            )
            total_bytes = sum(value for _, value in records)
            if total_bytes >= LARGE_EGRESS_BYTES:
                self._emit_rule(
                    "egress", "possible_data_exfiltration", log, host, len(records),
                    f"5 dakikada {total_bytes} bayt dışa aktarıldı",
                    "high", 75,
                )

        if event in {"network_connection", "new_connection"} and source:
            records = self._window_records(
                "connections", source, timestamp, CORRELATION_WINDOW,
                value=(
                    str(log.get("destination_ip") or log.get("destination_host") or ""),
                    str(log.get("destination_port") or ""),
                ),
                copies=repeat,
            )
            # Tek hedefe çok bağlantı tarama değildir. Hedef bilgisi hiç yoksa yalnızca sayıya bakılır.
            targets = {value for _, value in records if any(value)}
            if len(records) >= NETWORK_CONNECTION_THRESHOLD and (
                not targets or len(targets) >= NETWORK_SCAN_TARGET_THRESHOLD
            ):
                self._emit_rule(
                    "connections", "network_scan", log, source, len(records),
                    f"1 dakikada {len(records)} yeni ağ bağlantısı",
                    "medium", 65,
                )

        if event in {
            "http_request", "http_not_found", "http_unauthorized",
            "forbidden_access", "http_internal_error", "http_unavailable",
        }:
            if source:
                rate_key = (target, source, uri or event)
                records = self._window_records(
                    "http_rate", rate_key, timestamp, CORRELATION_WINDOW,
                    copies=repeat,
                )
                if len(records) >= HTTP_RATE_THRESHOLD:
                    self._emit_rule(
                        "http_rate", "http_flood", log, source, len(records),
                        f"1 dakikada {len(records)} HTTP isteği",
                        "high", 75,
                    )
                ddos_records = self._window_records(
                    "http_ddos", target, timestamp, CORRELATION_WINDOW,
                    value=source, copies=repeat,
                )
                if len(ddos_records) >= HTTP_DDOS_THRESHOLD:
                    alert_key = ("http_ddos", target)
                    existing_alert = self._rule_alert_index.get(alert_key)
                    if existing_alert is not None:
                        source_count = None
                        message = existing_alert["message"]
                    else:
                        requests_by_source = Counter(
                            address for _, address in ddos_records
                        )
                        source_count = sum(
                            count >= HTTP_DDOS_MIN_SOURCE_REQUESTS
                            for count in requests_by_source.values()
                        )
                        message = (
                            f"1 dakikada {len(ddos_records)} HTTP isteği "
                            f"{source_count} farklı kaynaktan {target} hedefine geldi"
                        )
                    if source_count is None or source_count >= HTTP_DDOS_SOURCE_THRESHOLD:
                        alert_log = dict(log)
                        alert_log["ip"] = None
                        alert_log["remote_host"] = target
                        self._emit_rule(
                            "http_ddos", "possible_ddos", alert_log, target,
                            len(ddos_records), message, "high", 85,
                        )

        if event in {"file_change", "file_rename", "file_encrypted"}:
            host = log.get("host") or source or "unknown host"
            process = log.get("process_name") or log.get("process") or "unknown process"
            key = (host, process)
            records = self._window_records(
                "file_changes", key, timestamp, CORRELATION_WINDOW, copies=repeat
            )
            # Derleme ve yedekleme de çok dosya değiştirir; kritik düzey şifreleme olayı ister.
            encrypted = event == "file_encrypted"
            if encrypted or len(records) >= FILE_CHANGE_THRESHOLD:
                self._emit_rule(
                    "file_encrypted" if encrypted else "file_changes",
                    "possible_ransomware", log, key, len(records),
                    f"{process} sürecinde 1 dakikada {len(records)} dosya değişikliği",
                    "critical" if encrypted else "medium", 90 if encrypted else 50,
                )
