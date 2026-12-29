import re
from datetime import datetime

# Bu dosya farklı servislere ait ham log satırlarını regex ile ayrıştırır
# ve detector.py'nin beklediği ortak sözlük (dict) formatına çevirir.
# Ortak alanlar: service, timestamp (datetime), level, event, username, ip, port, message


# 1. OpenSSH (OpenSSH_2k.log): "Failed password" satırlarından tarih, kullanıcı, IP ve port yakalar
SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)

# 2. Apache (Apache_2k.log): "[tarih] [seviye] mesaj" yapısını yakalar
APACHE_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+"
    r"\[(?P<level>\w+)\]\s+"
    r"(?P<message>.*)$"
)

# 3. Linux (Linux_2k.log): "tarih host process[pid]: mesaj" yapısını yakalar
LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# 4. HDFS (HDFS_2k.log): "YYMMDD HHMMSS pid SEVIYE bilesen: mesaj" yapısını yakalar
# (?=...) lookahead ifadeleri, mesajın herhangi bir yerindeki IP, port, block_id ve size alanlarını
# mesaj metnini tüketmeden isteğe bağlı olarak çıkarmamızı sağlar.
HDFS_PATTERN = re.compile(
    r"^(?P<date>\d{6})\s+"
    r"(?P<time>\d{6})\s+"
    r"(?P<pid>\d+)\s+"
    r"(?P<level>[A-Z]+)\s+"
    r"(?P<component>[^:]+):\s+"
    r"(?:(?=.*?\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?\b))?"
    r"(?:(?=.*?\b(?P<block_id>blk_-?\d+)\b))?"
    r"(?:(?=.*?\bsize\s+(?P<size>\d+)\b))?"
    r"(?P<message>.*)$"
)


def parse_ssh(line) -> dict:
    # OpenSSH satırında "Failed password" kalıbı ara; eşleşmezse None döndür
    match = SSH_PATTERN.search(line)
    if not match:
        return None

    # OpenSSH loglarında yıl bilgisi olmadığı için sabit yıl (2026) eklenip datetime'a çevrilir
    time_str = match.group("timestamp")
    log_time = datetime.strptime(f"2026 {time_str}", "%Y %b %d %H:%M:%S")

    return {
        "service": "ssh",
        "timestamp": log_time,
        "level": "WARNING",
        "event": "failed_login",
        "username": match.group("username"),
        "ip": match.group("ip"),
        "port": match.group("port"),
        "message": line.strip(),
    }


def parse_apache(line) -> dict:
    # Apache satırını tarih, seviye ve mesaj olarak ayır
    match = APACHE_PATTERN.search(line)
    if not match:
        return None

    message = match.group("message").strip()
    message_lower = message.lower()
    # Seviyeyi tüm servislerle tutarlı olması için büyük harfe çevir (error -> ERROR)
    level = match.group("level").upper()

    # Mesaj içeriğine ve seviyeye göre standart olay (event) adı ata
    if "directory index forbidden" in message_lower or "forbidden" in message_lower:
        event = "forbidden_access"
    elif "authentication failure" in message_lower or "password mismatch" in message_lower:
        event = "authentication_failure"
    elif "can't find child" in message_lower:
        event = "worker_error"
    elif "error state" in message_lower or "child init" in message_lower or level == "ERROR":
        event = "server_error"
    elif level == "NOTICE":
        event = "notice"
    else:
        event = None

    # Apache hata satırlarında varsa "[client X.X.X.X]" içindeki istemci IP'sini yakala
    ip_match = re.search(r"\[client\s+(\d{1,3}(?:\.\d{1,3}){3})\]", message)

    # Örnek Apache tarihi: "Sun Dec 04 04:47:44 2005" -> datetime nesnesine çevir
    timestamp = datetime.strptime(
        match.group("timestamp"),
        "%a %b %d %H:%M:%S %Y",
    )

    return {
        "service": "apache",
        "timestamp": timestamp,
        "level": level,
        "event": event,
        "username": None,
        "ip": ip_match.group(1) if ip_match else None,
        "port": None,
        "message": message,
    }


def parse_linux(line) -> dict:
    # Linux syslog satırını ayrıştır
    match = LINUX_PATTERN.search(line)
    if not match:
        return None

    message = match.group("message")
    message_lower = message.lower()

    # Mesajdaki anahtar kelimelere göre olay tipini belirle
    if "authentication failure" in message_lower or "failed password" in message_lower:
        event = "authentication_failure"
    elif "accepted password" in message_lower or "accepted publickey" in message_lower:
        event = "authentication_success"
    elif "session opened" in message_lower:
        event = "session_opened"
    elif "session closed" in message_lower:
        event = "session_closed"
    else:
        event = None

    # Kullanıcı adını önce "user=" / "ruser=" alanından, yoksa "Failed password for ..." kalıbından al
    user_match = re.search(r"\b(?:user|ruser)=([^\s]+)", message)
    if not user_match and "failed password" in message_lower:
        user_match = re.search(
            r"Failed password for (?:invalid user )?(\S+)",
            message,
            re.IGNORECASE,
        )

    # IP veya hostname bilgisini önce "rhost=" alanından, yoksa düz IPv4 kalıbından yakala
    ip_match = re.search(r"\brhost=([^\s]+)", message)
    if not ip_match:
        ip_match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", message)

    # Linux loglarında da yıl bilgisi olmadığı için sabit yıl (2026) eklenir
    timestamp = datetime.strptime(
        f"2026 {match.group('timestamp')}",
        "%Y %b %d %H:%M:%S",
    )

    return {
        "service": "linux",
        "timestamp": timestamp,
        "level": "WARNING" if event == "authentication_failure" else "INFO",
        "event": event,
        "username": user_match.group(1) if user_match else None,
        "ip": ip_match.group(1) if ip_match and ip_match.lastindex else
            ip_match.group(0) if ip_match else None,
        "port": None,
        "message": message,
    }

def parse_hdfs(line) -> dict:
    # HDFS log satırını ayrıştır
    match = HDFS_PATTERN.search(line)
    if not match:
        return None

    message = match.group("message").strip()
    message_lower = message.lower()
    level = match.group("level").upper()

    # HDFS mesaj içeriğine göre olay tipini sınıflandır
    if "got exception" in message_lower or level in ("ERROR", "FATAL"):
        event = "hdfs_exception"
    elif "deleting block" in message_lower or "delete:" in message_lower or "to delete" in message_lower:
        event = "block_deleted"
    elif "receiving block" in message_lower:
        event = "block_receiving"
    elif "received block" in message_lower:
        event = "block_received"
    elif "served block" in message_lower:
        event = "block_served"
    elif "addstoredblock" in message_lower:
        event = "block_stored"
    elif "allocateblock" in message_lower:
        event = "block_allocated"
    elif "verification succeeded" in message_lower:
        event = "block_verified"
    elif "terminating" in message_lower:
        event = "packet_responder_terminating"
    elif "replicate" in message_lower or "transfer block" in message_lower:
        event = "block_transfer"
    else:
        event = None

    # Exception satırlarında ilk IP DataNode'un kendi adresidir (örn. 10.251.30.85:50010);
    # uzak istemci IP'sini almak için "to /IP" kısmını kullanırız.
    ip = match.group("ip")
    port = match.group("port")
    if event == "hdfs_exception":
        client_match = re.search(r"\bto\s+/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", message)
        if client_match:
            ip = client_match.group(1)
            port = client_match.group(2)

    # Örnek HDFS tarihi: "081109 203615" -> 2008-11-09 20:36:15
    timestamp = datetime.strptime(
        f"{match.group('date')} {match.group('time')}",
        "%y%m%d %H%M%S",
    )

    return {
        "service": "hdfs",
        "timestamp": timestamp,
        "level": level,
        "event": event,
        "username": None,
        "ip": ip,
        "port": port,
        "message": message,
    }

def parser(log_type:str ,line):
    # Gelen servis tipine göre uygun ayrıştırma fonksiyonunu seçip çalıştırır
    parsers = {
        "ssh": parse_ssh,
        "apache": parse_apache,
        "linux": parse_linux,
        "hdfs": parse_hdfs
    }

    parse_fn = parsers.get(log_type)

    if parse_fn:
        return parse_fn(line)

    return None


# Test code for parser.py
"""
if __name__ == "__main__":
    # Test the parser with sample log lines
    result1 = parser("ssh", "Jan 12 14:23:45 server sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2")
    result2 = parser("apache", "[Sun Dec 04 04:53:16 2005] [error] mod_jk child workerEnv in error state 7")
    result3 = parser("linux", "Jun 28 20:58:53 combo sshd(pam_unix)[12677]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=62-192-102-94.dsl.easynet.nl  user=root")
    result4 = parser("hdfs", "081109 213028 2206 INFO dfs.DataNode$PacketResponder: Received block blk_3777400576053320362 of size 67108864 from /10.251.31.5")

    print(result1)
    print(result2)
    print(result3)
    print(result4)

    quit()

"""