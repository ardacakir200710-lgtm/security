import re
from datetime import datetime
from ipaddress import ip_address


SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
SSH_TIMESTAMP_PATTERN = re.compile(r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")
SSH_CONNECTION_PATTERN = re.compile(
    r"(?:Connection closed by|Disconnected from)"
    r"(?: invalid user)?\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
APACHE_PATTERN = re.compile(r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>\w+)\]\s+(?P<message>.*)$")
LINUX_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
HDFS_PATTERN = re.compile(
    r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+(?P<level>[A-Z]+)\s+"
    r"(?P<component>[^:]+):\s+"
    r"(?:(?=.*?\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?\b))?"
    r"(?:(?=.*?\b(?P<block_id>blk_-?\d+)\b))?"
    r"(?:(?=.*?\bsize\s+(?P<size>\d+)\b))?(?P<message>.*)$"
)
WINDOWS_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+"
    r"(?P<level>\w+)\s+"
    r"(?P<component>[^\s]+)\s+"
    r"(?P<message>.*)$"
)

IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _valid_ip(value):
    if not value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _base_log(service, timestamp, level, event, message, **extra):
    result = {
        "service": service,
        "timestamp": timestamp,
        "level": str(level or "UNKNOWN").upper(),
        "event": event,
        "username": extra.pop("username", None),
        "ip": _valid_ip(extra.pop("ip", None)),
        "port": extra.pop("port", None),
        "message": message.strip(),
    }
    result.update(extra)
    return result


def parse_ssh(line):
    timestamp_match = SSH_TIMESTAMP_PATTERN.search(line)
    if not timestamp_match:
        return None
    log_time = datetime.strptime(f"2026 {timestamp_match.group('timestamp')}", "%Y %b %d %H:%M:%S")
    message = line.strip()
    message_lower = message.lower()
    failed_match = SSH_PATTERN.search(line)
    connection_match = SSH_CONNECTION_PATTERN.search(line)
    ip_match = re.search(r"\b(?:rhost=|from\s+)(\d+\.\d+\.\d+\.\d+)", message)
    port_match = re.search(r"\bport\s+(?P<port>\d+)", message)
    username_match = re.search(r"\b(?:for\s+(?:invalid user\s+)?|user\s+)(?P<username>[^\s]+)", message)
    if failed_match:
        event, level, ip, port, username = "failed_login", "WARNING", failed_match.group("ip"), failed_match.group("port"), failed_match.group("username")
    elif "authentication failure" in message_lower:
        event, level = "authentication_failure", "WARNING"
        ip, port, username = ip_match.group(1) if ip_match else None, port_match.group("port") if port_match else None, username_match.group("username") if username_match else None
    elif "invalid user" in message_lower:
        event, level = "invalid_user", "WARNING"
        ip, port, username = ip_match.group(1) if ip_match else None, port_match.group("port") if port_match else None, username_match.group("username") if username_match else None
    elif "accepted password" in message_lower or "accepted publickey" in message_lower:
        event, level = "authentication_success", "INFO"
        ip, port, username = ip_match.group(1) if ip_match else None, port_match.group("port") if port_match else None, username_match.group("username") if username_match else None
    elif connection_match:
        event, level, ip = "connection_closed", "INFO", connection_match.group("ip")
        port, username = port_match.group("port") if port_match else None, None
    else:
        event, level = "ssh_event", "INFO"
        ip, port, username = ip_match.group(1) if ip_match else None, port_match.group("port") if port_match else None, username_match.group("username") if username_match else None
    return _base_log("ssh", log_time, level, event, message, username=username, ip=ip, port=port)


def parse_apache(line):
    match = APACHE_PATTERN.search(line)
    if not match:
        return None
    message = match.group("message").strip()
    message_lower = message.lower()
    level = match.group("level").upper()
    if "directory index forbidden" in message_lower or "forbidden" in message_lower:
        event = "forbidden_access"
    elif re.search(r"\b404\b", message_lower) or "not found" in message_lower:
        event = "http_not_found"
    elif re.search(r"\b401\b", message_lower) or "unauthorized" in message_lower:
        event = "http_unauthorized"
    elif re.search(r"\b500\b", message_lower) or "internal server error" in message_lower:
        event = "http_internal_error"
    elif re.search(r"\b503\b", message_lower) or "service unavailable" in message_lower:
        event = "http_unavailable"
    elif "authentication failure" in message_lower or "password mismatch" in message_lower:
        event = "authentication_failure"
    elif "can't find child" in message_lower:
        event = "worker_error"
    elif "error state" in message_lower or "child init" in message_lower or level == "ERROR":
        event = "server_error"
    else:
        event = "notice"
    ip_match = re.search(r"\[client\s+(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\]", message)
    timestamp = datetime.strptime(match.group("timestamp"), "%a %b %d %H:%M:%S %Y")
    return _base_log("apache", timestamp, level, event, message, ip=ip_match.group(1) if ip_match else None)


def parse_linux(line):
    match = LINUX_PATTERN.search(line)
    if not match:
        return None
    message = match.group("message")
    message_lower = message.lower()
    if "authentication failure" in message_lower or "failed password" in message_lower:
        event = "authentication_failure"
    elif "accepted password" in message_lower or "accepted publickey" in message_lower:
        event = "authentication_success"
    elif "session opened" in message_lower:
        event = "session_opened"
    elif "session closed" in message_lower:
        event = "session_closed"
    elif "sudo:" in message_lower:
        event = "sudo_command"
    elif "segmentation fault" in message_lower or "segfault" in message_lower:
        event = "process_crash"
    elif "out of memory" in message_lower or "oom-killer" in message_lower:
        event = "out_of_memory"
    elif "connection refused" in message_lower:
        event = "connection_refused"
    elif "connection reset" in message_lower:
        event = "connection_reset"
    else:
        event = None
    user_match = re.search(r"\b(?:user|ruser)=([^\s]+)", message)
    if not user_match and "failed password" in message_lower:
        user_match = re.search(r"Failed password for (?:invalid user )?(\S+)", message, re.IGNORECASE)
    ip_match = re.search(r"\brhost=([^\s]+)", message)
    if not ip_match:
        ip_match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", message)
    timestamp = datetime.strptime(f"2026 {match.group('timestamp')}", "%Y %b %d %H:%M:%S")
    ip = ip_match.group(1) if ip_match and ip_match.lastindex else ip_match.group(0) if ip_match else None
    return _base_log(
        "linux",
        timestamp,
        "WARNING" if event == "authentication_failure" else "INFO",
        event,
        message,
        username=user_match.group(1) if user_match else None,
        ip=ip,
    )


def parse_hdfs(line):
    match = HDFS_PATTERN.search(line)
    if not match:
        return None
    message = match.group("message").strip()
    level = match.group("level").upper()
    message_lower = message.lower()
    if "got exception" in message_lower or level in ("ERROR", "FATAL"):
        event = "hdfs_exception"
    elif "deleting block" in message_lower or "to delete" in message_lower:
        event = "block_deleted"
    elif "receiving block" in message_lower:
        event = "block_receiving"
    elif "received block" in message_lower:
        event = "block_received"
    elif "served block" in message_lower:
        event = "block_served"
    elif "verification succeeded" in message_lower:
        event = "block_verified"
    elif "terminating" in message_lower:
        event = "packet_responder_terminating"
    elif "replicate" in message_lower or "transfer block" in message_lower:
        event = "block_transfer"
    else:
        event = "hdfs_event"
    ip = match.group("ip")
    port = match.group("port")
    timestamp = datetime.strptime(f"{match.group('date')} {match.group('time')}", "%y%m%d %H%M%S")
    return _base_log("hdfs", timestamp, level, event, message, ip=ip, port=port)


def parse_windows(line):
    match = WINDOWS_PATTERN.search(line)
    if not match:
        return None

    message = match.group("message").strip()
    message_lower = message.lower()
    level = match.group("level").upper()
    component = match.group("component")

    if "audit failure" in message_lower:
        event = "windows_audit_failure"
    elif "audit success" in message_lower:
        event = "windows_audit_success"
    elif "access denied" in message_lower or "permission denied" in message_lower:
        event = "windows_access_denied"
    elif "failed" in message_lower or "failure" in message_lower:
        event = "windows_failure"
    elif "error" in message_lower or level in {"ERROR", "CRITICAL"}:
        event = "windows_error"
    elif "warning" in message_lower or level == "WARNING":
        event = "windows_warning"
    elif level == "INFO":
        event = "windows_info"
    else:
        event = "windows_event"

    timestamp = datetime.strptime(
        match.group("timestamp"),
        "%Y-%m-%d %H:%M:%S",
    )

    ip_match = IP_PATTERN.search(message)
    return _base_log(
        "windows",
        timestamp,
        level,
        event,
        message,
        ip=_valid_ip(ip_match.group(0)) if ip_match else None,
        component=component,
    )


def parser(log_type, line):
    parsers = {
        "ssh": parse_ssh,
        "apache": parse_apache,
        "linux": parse_linux,
        "hdfs": parse_hdfs,
        "windows": parse_windows,
    }
    return parsers.get(log_type, lambda _: None)(line)
