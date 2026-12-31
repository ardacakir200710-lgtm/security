"""Ham log satırlarını ortak bir sözlük biçimine çevirir."""

import json
import re
from datetime import datetime, timedelta, timezone

from config import LOG_YEARS
from ip_utils import normalize_ip

from .regex_patterns import (
    ANDROID_PATTERN,
    APACHE_ACCESS_PATTERN,
    APACHE_CLIENT_PATTERN,
    APACHE_PATTERN,
    BGL_PATTERN,
    FROM_PATTERN,
    HDFS_PATTERN,
    HTTP_STATUS_PATTERN,
    IPV4_PATTERN,
    IPV4_WITH_PORT_PATTERN,
    JOURNAL_PATTERN,
    PAM_USER_PATTERN,
    REPEATED_PATTERN,
    RHOST_PATTERN,
    SSH_ACCEPTED_PATTERN,
    SSH_REVERSE_DNS_PATTERN,
    SSH_CLOSED_PATTERN,
    SSH_FAILED_PATTERN,
    SSH_INVALID_USER_PATTERN,
    SYSLOG_PATTERN,
    WINDOWS_IP_PATTERN,
    WINDOWS_PATTERN,
)

# Bazı kaynaklar seviyeyi kısaltır; karşılaştırma için hepsi tek yazıma çevrilir.
LEVEL_ALIASES = {"WARN": "WARNING", "ERR": "ERROR", "CRIT": "CRITICAL"}
# HTTP durum kodu -> bizim kullandığımız olay adı.
HTTP_STATUS_EVENTS = {
    "401": "http_unauthorized",
    "403": "forbidden_access",
    "404": "http_not_found",
    "500": "http_internal_error",
    "503": "http_unavailable",
}
# 29 Şubat için en fazla 8 yıl geriye bakmak yeterlidir (ör. 1896-1904).
MAX_YEAR_LOOKBACK = 8


# Adı "_" ile başlayan fonksiyonlar yalnızca bu dosyanın içinde kullanılır.
# Parametrelerdeki "*" sonrası değerler adıyla verilmek zorundadır (source=... gibi).
def _build_log(service, timestamp, level, event, message, *, source=None,
               username=None, port=None, component=None, repeat=1, request_uri=None,
               http_method=None, http_status=None, response_bytes=None, protocol=None):
    """Tüm ayrıştırıcıların döndürdüğü ortak kaydı oluşturur.

    source bir IP ise "ip", değilse (ör. DNS adı) "remote_host" alanına yazılır.
    repeat, satırın temsil ettiği olay sayısıdır ("message repeated N times").
    """
    level = str(level or "UNKNOWN").upper()
    ip = normalize_ip(source)
    return {
        "service": service,
        "timestamp": timestamp,
        "level": LEVEL_ALIASES.get(level, level),
        "event": event,
        "username": (username or "").strip() or None,
        "ip": ip,
        "remote_host": source.lower() if source and not ip else None,
        "port": port,
        "message": message.strip(),
        "component": component,
        "repeat": repeat,
        "request_uri": request_uri,
        "http_method": http_method,
        "http_status": http_status,
        "response_bytes": response_bytes,
        "protocol": protocol,
    }


def _parse_syslog_timestamp(value, year=None, now=None):
    """Yılsız syslog tarihini çevirir."""
    return _parse_yearless_timestamp(value, "%b %d %H:%M:%S", year, now)


def _parse_yearless_timestamp(value, value_format, year=None, now=None):
    """Yılsız tarihi çevirir; yıl verilmezse gelecekte kalmayan en yakın yılı seçer."""
    # Yıl config.LOG_YEARS içinde tanımlıysa tahmine gerek yoktur.
    if year is not None:
        return datetime.strptime(f"{year} {value}", f"%Y {value_format}")

    # Sunucu saatleri arasındaki küçük farklar için bir günlük pay bırakılır.
    latest_allowed = (now or datetime.now()) + timedelta(days=1)
    # Bu yıldan başlayıp geriye doğru, tarihi geçerli kılan ilk yılı arar.
    for candidate_year in range(latest_allowed.year, latest_allowed.year - MAX_YEAR_LOOKBACK - 1, -1):
        try:
            timestamp = datetime.strptime(f"{candidate_year} {value}", f"%Y {value_format}")
        except ValueError:
            continue  # 29 Şubat bu yılda yok ya da tarih tamamen geçersiz.
        if timestamp <= latest_allowed:
            return timestamp
    raise ValueError(f"Geçersiz tarih: {value}")


def _unwrap_repeated(message):
    """"message repeated N times: [ ... ]" satırından asıl mesajı ve N değerini çıkarır."""
    match = REPEATED_PATTERN.match(message)
    if not match:
        return message, 1
    # Örnek: "message repeated 5 times: [ X ]" -> ("X", 5)
    return match.group("message"), max(1, int(match.group("count")))


# Kalıbı metinde arar; bulursa istenen isimli parçayı, bulamazsa None döndürür.
def _group(pattern, text, name):
    match = pattern.search(text)
    return match.group(name) if match else None


def _classify_ssh(message):
    """SSH mesajından (olay, seviye, alanlar) üçlüsünü çıkarır."""
    # Kalıplar sırayla denenir; ilk eşleşen kalıp olayın türünü belirler.
    for pattern, event, level in (
        (SSH_FAILED_PATTERN, "failed_login", "WARNING"),
        (SSH_INVALID_USER_PATTERN, "invalid_user", "WARNING"),
        (SSH_ACCEPTED_PATTERN, "authentication_success", "INFO"),
        (SSH_CLOSED_PATTERN, "connection_closed", "INFO"),
    ):
        match = pattern.match(message)
        if match:
            # groupdict(), kalıptaki isimli parçaları {"username": ..., "source": ...} yapar.
            return event, level, match.groupdict()

    match = SSH_REVERSE_DNS_PATTERN.match(message)
    if match:
        # Uyarının iki yazımı var; hangisi eşleştiyse IP o gruptan alınır. Tek başına
        # yalnızca bozuk bir DNS kaydını gösterir, bu yüzden bilgi düzeyindedir.
        return "reverse_dns_mismatch", "INFO", {
            "source": normalize_ip(match.group("reverse_source") or match.group("address_source")),
            "hostname": match.group("reverse_host") or match.group("address_host"),
        }

    rhost = _group(RHOST_PATTERN, message, "source")
    if rhost and "authentication failure" in message.lower():
        # sshd aynı deneme için "Failed password" satırı da yazar. Denemenin iki
        # kez sayılmaması için PAM satırı ayrı bir olay olarak tutulur.
        username = _group(PAM_USER_PATTERN, message, "username")
        return "pam_authentication_failures", "WARNING", {"source": rhost, "username": username}

    # "from" sonrası her zaman adres olmayabilir; yalnızca geçerli IP kabul edilir.
    return "ssh_event", "INFO", {"source": normalize_ip(_group(FROM_PATTERN, message, "source"))}


# Her parse_* fonksiyonu aynı yolu izler: satırı kalıpla eşleştir, tarihi çevir,
# olay türünü belirle, ortak biçimde kayıt döndür. Eşleşme yoksa None döner.
def parse_ssh(line, year=None):
    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None
    timestamp = _parse_syslog_timestamp(match.group("timestamp"), year)
    original_message = match.group("message")
    message, repeat = _unwrap_repeated(original_message)
    event, level, fields = _classify_ssh(message)
    hostname = fields.pop("hostname", None)
    # **fields, sözlükteki source/username/port değerlerini ayrı parametreler olarak geçirir.
    log = _build_log("ssh", timestamp, level, event, original_message, repeat=repeat, **fields)
    if hostname:
        log["hostname"] = hostname.lower()
    return log


# Mesaj içindeki ifadelere göre olay adını seçer. Sıra önemlidir: ilk uyan kural kazanır.
def _apache_event(message, level):
    message_lower = message.lower()
    status_event = HTTP_STATUS_EVENTS.get(_group(HTTP_STATUS_PATTERN, message, "status"))
    if status_event:
        return status_event
    if "forbidden" in message_lower or "client denied by server configuration" in message_lower:
        return "forbidden_access"
    if "not found" in message_lower:
        return "http_not_found"
    if "unauthorized" in message_lower:
        return "http_unauthorized"
    if "internal server error" in message_lower:
        return "http_internal_error"
    if "service unavailable" in message_lower:
        return "http_unavailable"
    if "authentication failure" in message_lower or "password mismatch" in message_lower:
        return "authentication_failure"
    if "can't find child" in message_lower:
        return "worker_error"
    if "error state" in message_lower or "child init" in message_lower or level == "ERROR":
        return "server_error"
    return "notice"


def _apache_client(message, has_port):
    """[client ...] alanından (ip, port) çıkarır; Apache 2.4 IPv6'ya da port ekler."""
    client = _group(APACHE_CLIENT_PATTERN, message, "client")
    if not client:
        return None, None
    ipv4 = IPV4_WITH_PORT_PATTERN.match(client)
    if ipv4:
        return normalize_ip(ipv4.group("ip")), ipv4.group("port")
    if has_port:
        # IPv6'nın içinde de ":" vardır; port her zaman sonuncu ":" sonrasındadır.
        address, _, port = client.rpartition(":")
        return normalize_ip(address), port
    return normalize_ip(client), None


def parse_apache(line, year=None):
    access_match = APACHE_ACCESS_PATTERN.match(line)
    if access_match:
        timestamp = datetime.strptime(
            access_match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z"
        ).astimezone(timezone.utc).replace(tzinfo=None)
        status = int(access_match.group("status"))
        status_event = {
            401: "http_unauthorized",
            403: "forbidden_access",
            404: "http_not_found",
            500: "http_internal_error",
            503: "http_unavailable",
        }
        event = status_event.get(status, "http_request")
        method, uri, protocol = (
            access_match.group("method"),
            access_match.group("uri"),
            access_match.group("protocol"),
        )
        message = f'{method} {uri} HTTP/{protocol or "?"} {status}'
        return _build_log(
            "apache", timestamp, "WARNING" if status >= 400 else "INFO",
            event, message, source=access_match.group("client"),
            request_uri=uri, http_method=method, http_status=status,
            response_bytes=(
                int(access_match.group("bytes"))
                if access_match.group("bytes") != "-" else 0
            ),
            protocol=protocol,
        )

    match = APACHE_PATTERN.match(line)
    if not match:
        return None
    raw_timestamp = match.group("timestamp")
    # Apache 2.4 saniyenin kesirini de yazar (04:47:44.123456); %f bu kısmı okur.
    timestamp_format = "%a %b %d %H:%M:%S.%f %Y" if "." in raw_timestamp else "%a %b %d %H:%M:%S %Y"
    timestamp = datetime.strptime(raw_timestamp, timestamp_format)
    message = match.group("message").strip()
    level = match.group("level").upper()
    ip, port = _apache_client(message, has_port=match.group("module") is not None)
    return _build_log("apache", timestamp, level, _apache_event(message, level), message, source=ip, port=port)


# Linux mesajının olay adını seçer; ilgilenmediğimiz satırlarda None döner.
def _linux_event(process, message):
    message_lower = message.lower()
    if message_lower.startswith("pam_unix(sshd:") and "authentication failure" in message_lower:
        return "pam_authentication_failures"  # Bkz. _classify_ssh: "Failed password" ile aynı deneme.
    if "authentication failure" in message_lower or "failed password" in message_lower:
        return "authentication_failure"
    if "accepted password" in message_lower or "accepted publickey" in message_lower:
        return "authentication_success"
    if "session opened" in message_lower:
        return "session_opened"
    if "session closed" in message_lower:
        return "session_closed"
    if process == "sudo" and "command=" in message_lower:
        return "sudo_command"
    if "segmentation fault" in message_lower or "segfault" in message_lower:
        return "process_crash"
    if "out of memory" in message_lower or "oom-killer" in message_lower:
        return "out_of_memory"
    if "connection refused" in message_lower:
        return "connection_refused"
    if "connection reset" in message_lower:
        return "connection_reset"
    return None


def _linux_source(message):
    """Uzak adresi bulur: önce rhost= (IP veya DNS adı), sonra "from <ip>", sonra ilk IPv4."""
    return (
        _group(RHOST_PATTERN, message, "source")
        or normalize_ip(_group(FROM_PATTERN, message, "source"))
        or normalize_ip(_group(IPV4_PATTERN, message, "ip"))
    )


def _parse_sshd_signal(service, process, timestamp, original_message, message, repeat, component=None):
    """auth.log/journald içindeki sshd satırlarından ters DNS ve geçersiz kullanıcı olaylarını ayırır."""
    # OpenSSH 9.8 ve sonrası bu satırları "sshd-session" adıyla yazar.
    if process not in ("sshd", "sshd-session"):
        return None
    event, level, fields = _classify_ssh(message)
    if event not in ("reverse_dns_mismatch", "invalid_user"):
        return None
    hostname = fields.pop("hostname", None)
    log = _build_log(
        service, timestamp, level, event, original_message,
        repeat=repeat, component=component, **fields,
    )
    if hostname:
        log["hostname"] = hostname.lower()
    return log


def parse_linux(line, year=None):
    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None
    timestamp = _parse_syslog_timestamp(match.group("timestamp"), year)
    process = match.group("process")
    original_message = match.group("message")
    message, repeat = _unwrap_repeated(original_message)

    sshd_log = _parse_sshd_signal("linux", process, timestamp, original_message, message, repeat)
    if sshd_log:
        return sshd_log

    # Linux logunda da sshd satırları bulunabilir; onlar için SSH kalıpları kullanılır.
    ssh_match = SSH_FAILED_PATTERN.match(message) or SSH_ACCEPTED_PATTERN.match(message)
    if ssh_match:
        fields = ssh_match.groupdict()
    else:
        username = _group(PAM_USER_PATTERN, message, "username")
        # sudo satırı "bob : TTY=pts/0 ; ... COMMAND=..." biçimindedir; ilk parça kullanıcıdır.
        if process == "sudo" and not username:
            username = message.partition(" : ")[0].strip() if " : " in message else None
        fields = {"source": _linux_source(message), "username": username}

    event = _linux_event(process, message)
    level = "WARNING" if event in ("authentication_failure", "pam_authentication_failures") else "INFO"
    return _build_log("linux", timestamp, level, event, original_message, repeat=repeat, **fields)


def parse_journal(line, year=None):
    match = JOURNAL_PATTERN.match(line)
    if not match:
        return None
    timestamp = datetime.fromisoformat(
        match.group("timestamp").replace("Z", "+00:00")
    ).astimezone(timezone.utc).replace(tzinfo=None)
    process = match.group("process")
    original_message = match.group("message")
    message, repeat = _unwrap_repeated(original_message)
    sshd_log = _parse_sshd_signal(
        "journal", process, timestamp, original_message, message, repeat, component=process,
    )
    if sshd_log:
        return sshd_log
    ssh_match = SSH_FAILED_PATTERN.match(message) or SSH_ACCEPTED_PATTERN.match(message)
    if ssh_match:
        event, level, fields = _classify_ssh(message)
    else:
        fields = {
            "source": _linux_source(message),
            "username": _group(PAM_USER_PATTERN, message, "username"),
        }
        event = _linux_event(process, message)
        level = (
            "WARNING"
            if event in ("authentication_failure", "pam_authentication_failures")
            else "INFO"
        )
    return _build_log(
        "journal", timestamp, level, event, original_message,
        repeat=repeat, component=process, **fields,
    )


# HDFS mesajının olay adını seçer.
def _hdfs_event(message, level):
    message_lower = message.lower()
    if level in ("ERROR", "FATAL"):
        return "hdfs_exception"
    if "got exception" in message_lower:
        # İstemci bağlantıyı erken kapatınca da yazılır; ancak yığılırsa uyarı üretir.
        return "hdfs_warning"
    if "deleting block" in message_lower or "to delete" in message_lower:
        return "block_deleted"
    if "receiving block" in message_lower:
        return "block_receiving"
    if "received block" in message_lower:
        return "block_received"
    if "served block" in message_lower:
        return "block_served"
    if "verification succeeded" in message_lower:
        return "block_verified"
    if "terminating" in message_lower:
        return "packet_responder_terminating"
    if "replicate" in message_lower or "transfer block" in message_lower:
        return "block_transfer"
    return "hdfs_event"


def parse_hdfs(line, year=None):
    match = HDFS_PATTERN.match(line)
    if not match:
        return None
    timestamp = datetime.strptime(f"{match.group('date')} {match.group('time')}", "%y%m%d %H%M%S")
    message = match.group("message").strip()
    level = match.group("level")
    # Mesajda birden fazla IP olabilir; ilk geçen adres kaynak kabul edilir.
    address = IPV4_PATTERN.search(message)
    return _build_log(
        "hdfs", timestamp, level, _hdfs_event(message, level), message,
        source=normalize_ip(address.group("ip")) if address else None,
        port=address.group("port") if address else None,
    )


# Windows mesajının olay adını seçer; özel durumlar genel olanlardan önce denenir.
def _windows_event(message, level):
    message_lower = message.lower()
    if any(marker in message_lower for marker in ("audit failure", "failed to log on", "logon failure")):
        return "windows_audit_failure"
    if "audit success" in message_lower:
        return "windows_audit_success"
    if "access denied" in message_lower or "permission denied" in message_lower:
        return "windows_access_denied"
    # "error" kelimesi hata kodlarında ve "0 errors" gibi ifadelerde de geçer; düzey esas alınır.
    if level in {"ERROR", "CRITICAL", "FATAL"}:
        return "windows_error"
    if "failed" in message_lower or "failure" in message_lower:
        return "windows_failure"
    if "warning" in message_lower or level == "WARNING":
        return "windows_warning"
    if level == "INFO":
        return "windows_info"
    return "windows_event"


def parse_windows(line, year=None):
    match = WINDOWS_PATTERN.match(line)
    if not match:
        return None
    timestamp = datetime.strptime(match.group("timestamp"), "%Y-%m-%d %H:%M:%S")
    message = match.group("message").strip()
    level = match.group("level").upper()
    return _build_log(
        "windows", timestamp, level, _windows_event(message, level), message,
        source=normalize_ip(_group(WINDOWS_IP_PATTERN, message, "ip")),
        component=match.group("component"),
    )


ANDROID_LEVELS = {"V": "VERBOSE", "D": "DEBUG", "I": "INFO", "W": "WARNING", "E": "ERROR", "F": "FATAL"}


# Tam kelime aranır; "anr" düz aranırsa "ScanRequested" gibi adların içinde de bulunur.
ANDROID_CRASH_PATTERN = re.compile(r"\bcrash(?:ed|es|ing)?\b|\banr\b", re.IGNORECASE)
ANDROID_DENIED_MARKERS = ("permission denied", "permission denial", "security exception", "securityexception")


def _android_event(message, level):
    message_lower = message.lower()
    if "fatal exception" in message_lower or level == "FATAL":
        return "android_fatal"
    if any(marker in message_lower for marker in ANDROID_DENIED_MARKERS):
        return "android_access_denied"
    if ANDROID_CRASH_PATTERN.search(message) or level == "ERROR":
        return "android_error"
    if level == "WARNING":
        return "android_warning"
    if level == "INFO":
        return "android_info"
    return "android_event"


def parse_android(line, year=None):
    match = ANDROID_PATTERN.match(line)
    if not match:
        return None
    timestamp = _parse_yearless_timestamp(match.group("timestamp"), "%m-%d %H:%M:%S.%f", year)
    level_code = match.group("level")
    level = ANDROID_LEVELS[level_code]
    message = match.group("message").strip()
    return _build_log(
        "android", timestamp, level, _android_event(message, level), message,
        component=match.group("component"),
    )


def _bgl_event(message, level):
    message_lower = message.lower()
    # Donanımın kendi düzelttiği hatalar olağandır ("... parity error corrected").
    if level == "INFO" and "correct" in message_lower and "uncorrect" not in message_lower:
        return "bgl_event"
    if level in ("FATAL", "SEVERE") or ("fatal" in message_lower and level != "INFO"):
        return "bgl_fatal"
    if any(marker in message_lower for marker in ("parity", "machine check", "hardware error")):
        return "bgl_hardware_event"
    # INFO satırlarındaki "exception"/"warning" kelimeleri sayaç raporlarında da geçer.
    if level == "INFO":
        return "bgl_event"
    if level == "ERROR" or "error" in message_lower or "exception" in message_lower:
        return "bgl_error"
    if level in ("WARN", "WARNING") or "warning" in message_lower:
        return "bgl_warning"
    return "bgl_event"


def parse_bgl(line, year=None):
    match = BGL_PATTERN.match(line)
    if not match:
        return None
    timestamp_text = match.group("timestamp").replace("-", ":", 3)
    timestamp = datetime.strptime(timestamp_text, "%Y:%m:%d:%H.%M.%S.%f")
    level = match.group("level").upper()
    level = "WARNING" if level == "WARN" else "ERROR" if level == "SEVERE" else level
    message = match.group("message").strip()
    address = IPV4_PATTERN.search(message)
    return _build_log(
        "bgl", timestamp, level, _bgl_event(message, level), message,
        source=normalize_ip(address.group("ip")) if address else None,
        port=address.group("port") if address else None,
        component=f"{match.group('facility')} {match.group('component')}",
    )


def _parse_json_event(line, log_type):
    """Parse normalized JSON Lines telemetry while retaining source-specific fields."""
    data = json.loads(line)
    if not isinstance(data, dict) or not isinstance(data.get("timestamp"), str):
        return None
    if not isinstance(data.get("event"), str):
        return None
    timestamp = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    log = dict(data)
    log["service"] = str(data.get("service") or log_type).lower()
    log["timestamp"] = timestamp
    log["level"] = str(data.get("level") or "INFO").upper()
    log["message"] = str(data.get("message") or data["event"])
    repeat = int(data.get("repeat") or 1)
    if not 1 <= repeat <= 10000:
        return None
    log["repeat"] = repeat
    return log


# Log türü -> o türü ayrıştıran fonksiyon. Yeni bir tür eklemek için buraya yazılır.
PARSERS = {
    "ssh": parse_ssh,
    "apache": parse_apache,
    "linux": parse_linux,
    "auth": parse_linux,
    "journal": parse_journal,
    "hdfs": parse_hdfs,
    "windows": parse_windows,
    "android": parse_android,
    "bgl": parse_bgl,
}


def timestamp_is_utc(log_type, line):
    """parse_line'ın bu satır için UTC mi, yoksa sunucunun yerel saatini mi döndürdüğünü söyler."""
    stripped = line.strip()
    # Saat dilimi yazan biçimler ayrıştırılırken UTC'ye çevrilir; JSON'da dilim yoksa UTC sayılır.
    return (
        log_type == "journal" or stripped.startswith("{")
        or (log_type == "apache" and APACHE_ACCESS_PATTERN.match(stripped) is not None)
    )


def parse_line(log_type, line, *, live=False):
    """Satırı ayrıştırır; biçimi tanınmayan veya tarihi geçersiz satırda None döndürür.

    LOG_YEARS örnek dosyaların yılıdır; live=True iken kullanılmaz.
    """
    stripped = line.strip()
    if stripped.startswith("{"):
        try:
            return _parse_json_event(stripped, log_type)
        except (ValueError, TypeError):
            return None
    parse = PARSERS.get(log_type)
    if parse is None:
        return None
    try:
        return parse(stripped, year=None if live else LOG_YEARS.get(log_type))
    # strptime geçersiz tarihte ValueError verir. Tek bozuk satır tüm analizi
    # durdurmasın diye satır "eşleşmedi" sayılır.
    except ValueError:
        return None
