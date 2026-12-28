import re
from datetime import datetime

# Tarih, kullanıcı adı, IP ve port yakalayan Regex
# 0 openssh 1 apache 2 linux 3 hdfs


# 1. OpenSSH (OpenSSH_2k.log)
SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)

# 2. Apache (Apache_2k.log)
APACHE_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+"
    r"\[(?P<level>\w+)\]\s+"
    r"(?P<message>.*)$"
)

# 3. Linux (Linux_2k.log)
LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?:(?=.*?\brhost=(?P<ip>\S+)))?"
    r"(?:(?=.*?\buser=(?P<username>\S+)))?"
    r"(?P<message>.*)$"
)

# 4. HDFS (HDFS_2k.log)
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
    # OpenSSH Regex
    
    match = OPENSSH_PATTERN.search(line)
    if not match:
        return None

    time_str = match.group(1)
    username = match.group(2)
    ip = match.group(3)
    port = match.group(4)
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


# ileride error mesajlarinden kritik bir hata olup olmadigini anlamak icin kullanilabilinir.
def parse_apache(line) -> dict:
    match = APACHE_PATTERN.search(line)
    if not match:
        return None

    return {
        "service": "apache",
        "timestamp": match.group("timestamp"),
        "level": match.group("level"),
        "event": None,
        "username": None,
        "ip": None,
        "port": None,
        "message": match.group("message"),
    }


def parse_linux(line)-> dict:
    # Linux Regex

    match = LINUX_PATTERN.search(line)
    if not match:
        return None

    return {
        "service": "linux",
        "timestamp": match.group("timestamp"),
        "level": None,
        "event": event,
        "username": user_match.group(1) if user_match else None,
        "ip": rhost_match.group(1) if rhost_match else None,
        "port": None,
        "message": msg,
    }

def parse_hdfs(line) -> dict: 
    # HDFS Regex

    match = HDFS_PATTERN.search(line)
    if not match:
        return None

    return {
        "service": "hdfs",
        "timestamp": f"{match.group('date')} {match.group('time')}",
        "level": match.group("level"),
        "event": None,
        "username": None,
        "ip": ip_match.group("ip") if ip_match else None,
        "port": ip_match.group("port") if ip_match else None,
        "message": msg,
    }

def parser(log_type:str ,line):
    parsers = {
        "ssh": parse_ssh,
        "apache": parse_apache,
        "linux": parse_linux,
        "hdfs": parse_hdfs
    }

    parser = parsers.get(log_type)

    if parser:
        return parser(line)

    return None



