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
    
    match = SSH_PATTERN.search(line)
    if not match:
        return None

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


def parse_linux(line) -> dict:
    # Linux Regex

    match = LINUX_PATTERN.search(line)
    if not match:
        return None

    return {
        "service": "linux",
        "timestamp": match.group("timestamp"),
        "level": None,
        "event": "authentication_failure"
        if "authentication failure" in match.group("message")
        else None,
        "username": match.group("username"),
        "ip": match.group("ip"),
        "port": None,
        "message": match.group("message"),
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
        "ip": match.group("ip"),
        "port": match.group("port"),
        "message": match.group("message"),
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


#test code.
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