"""Testler için canlı telemetri veritabanı ve eğitim eşiğini geçen örnek kayıtlar üretir."""

from datetime import datetime, timedelta, timezone

from parser import parse_line
from web.telemetry import TelemetryStore

START = datetime(2026, 12, 30, 8)


def apache_lines(count=600):
    """Dakikada altı olağan istek ve sonda, genel IP'den gelen tek bir nadir satır."""
    lines = [
        f"[{START + timedelta(seconds=10 * index):%a %b %d %H:%M:%S %Y}] [notice] "
        f"jk2_init() Found child {6000 + index} in scoreboard slot {index % 10}"
        for index in range(count)
    ]
    rare = START + timedelta(seconds=10 * count)
    lines.append(
        f"[{rare:%a %b %d %H:%M:%S %Y}] [error] [client 222.166.160.184] "
        "Directory index forbidden by rule: /var/www/html/"
    )
    return lines


def ssh_lines(count=600):
    """Olağan girişler ve sonda, genel IP'den gelen tek bir nadir ve şüpheli satır."""
    lines = [
        f"{START + timedelta(seconds=10 * index):%b %d %H:%M:%S} h sshd[1]: "
        "Accepted publickey for bob from 10.0.0.5 port 22 ssh2"
        for index in range(count)
    ]
    rare = START + timedelta(seconds=10 * count)
    lines.append(f"{rare:%b %d %H:%M:%S} h sshd[1]: Invalid user oracle from 8.8.8.8")
    return lines


def busy_address_lines():
    """20 sakin adres, olağan girişler ve bir dakikada 40 kez deneyen 8.8.8.8."""
    lines = ssh_lines()[:-1]
    lines += [f"Dec 30 10:{i:02}:00 h sshd[1]: Failed password for root from 1.1.1.{i} port 22 ssh2"
              for i in range(1, 21)]
    lines += [f"Dec 30 11:00:{i:02} h sshd[1]: Failed password for user{i} from 8.8.8.8 port 22 ssh2"
              for i in range(40)]
    return lines


def parsed(log_type, lines):
    return [parse_line(log_type, line) for line in lines]


def record(log_type, line, **extra):
    return {
        "event_type": "log_line", "agent_id": "agent-a", "hostname": "test-host", "os": "Linux",
        "timestamp": datetime.now(timezone.utc).isoformat(), "log_type": log_type, "line": line, **extra,
    }


def ingest(store, log_type, lines, **extra):
    records = [record(log_type, line, **extra) for line in lines]
    for start in range(0, len(records), 100):
        store.ingest_batch(records[start:start + 100])


def build_database(path, sources):
    """sources: {ad: (log türü, satırlar)}"""
    store = TelemetryStore(path)
    try:
        for title, (log_type, lines) in sources.items():
            ingest(store, log_type, lines, source=title)
        return store.findings()["items"]
    finally:
        store.close()
