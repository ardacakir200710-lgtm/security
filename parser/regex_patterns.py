import re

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

__all__ = [
    "SSH_PATTERN",
    "SSH_TIMESTAMP_PATTERN",
    "SSH_CONNECTION_PATTERN",
    "APACHE_PATTERN",
    "LINUX_PATTERN",
    "HDFS_PATTERN",
    "WINDOWS_PATTERN",
    "IP_PATTERN",
]