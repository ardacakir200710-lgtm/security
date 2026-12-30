"""Bounded, thread-safe storage and rule evaluation for endpoint telemetry."""

import json
import threading
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from detector import Detector, is_suspicious
from ip_utils import normalize_ip
from parser import parse_line
from parser.parser import PARSERS

MAX_BATCH_SIZE = 100
MAX_BODY_SIZE = 1024 * 1024
MAX_EVENT_RECORDS = 5000
MAX_ALERT_RECORDS = 1000
MAX_AGENTS = 250
MAX_NETWORK_KEYS = 5000
MAX_FIRED_KEYS = 2000
OFFLINE_AFTER = timedelta(seconds=45)
NETWORK_WINDOW = timedelta(seconds=60)
CONNECTION_BURST_THRESHOLD = 30
FAILED_BURST_THRESHOLD = 10
SENSITIVE_REMOTE_PORTS = frozenset({22, 23, 445, 3389, 5900, 5985, 5986})
FAILED_STATUSES = frozenset({
    "failed", "error", "denied", "refused", "timeout", "blocked",
    "syn_sent", "conn_refused", "unreachable",
})
LEVEL_SEVERITY = {
    "CRITICAL": "critical",
    "FATAL": "critical",
    "ERROR": "high",
    "WARNING": "medium",
}


class TelemetryError(ValueError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code


def _text(value: Any, field: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str):
        raise TelemetryError(422, f"{field} metin olmalıdır")
    value = value.strip()
    if required and not value:
        raise TelemetryError(422, f"{field} zorunludur")
    if len(value) > limit or any(ord(char) < 32 and char not in "\t" for char in value):
        raise TelemetryError(422, f"{field} biçimi veya uzunluğu geçersiz")
    return value


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise TelemetryError(422, "timestamp ISO-8601 metni olmalıdır")
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TelemetryError(422, "timestamp ISO-8601 biçiminde değil") from exc
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _port(value: Any, field: str):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise TelemetryError(422, f"{field} 1-65535 aralığında tam sayı veya null olmalıdır")
    return value


def _normalize_record(record: Any) -> dict:
    if not isinstance(record, dict):
        raise TelemetryError(422, "Her telemetri kaydı JSON nesnesi olmalıdır")
    kind = record.get("event_type")
    if kind is None:
        kind = "log_line" if "line" in record else "network" if "remote_ip" in record else None
    if kind not in {"heartbeat", "log_line", "network"}:
        raise TelemetryError(422, "event_type heartbeat, log_line veya network olmalıdır")

    normalized = {
        "event_type": kind,
        "agent_id": _text(record.get("agent_id"), "agent_id", 128),
        "hostname": _text(record.get("hostname"), "hostname", 255),
        "os": _text(record.get("os"), "os", 80),
        "timestamp_dt": _parse_timestamp(record.get("timestamp")),
    }

    if kind == "heartbeat":
        return normalized

    if kind == "log_line":
        log_type = _text(record.get("log_type"), "log_type", 30).lower()
        line = _text(record.get("line"), "line", 16384)
        if log_type not in PARSERS:
            raise TelemetryError(422, f"Desteklenmeyen log_type: {log_type}")
        parsed = parse_line(log_type, line)
        if parsed is None:
            raise TelemetryError(400, "Log satırı desteklenen biçimde ayrıştırılamadı")
        normalized.update({"log_type": log_type, "line": line, "parsed": parsed})
        return normalized

    protocol = _text(record.get("protocol"), "protocol", 8).upper()
    if protocol not in {"TCP", "UDP"}:
        raise TelemetryError(422, "protocol TCP veya UDP olmalıdır")
    address_fields = {}
    for field in ("local_ip", "remote_ip"):
        raw_ip = record.get(field)
        normalized_ip = normalize_ip(raw_ip)
        if normalized_ip is None:
            raise TelemetryError(422, f"{field} geçerli bir IPv4/IPv6 adresi olmalıdır")
        address_fields[field] = normalized_ip
    pid = record.get("pid")
    if pid is not None and (isinstance(pid, bool) or not isinstance(pid, int) or pid < 0):
        raise TelemetryError(422, "pid sıfır veya pozitif tam sayı ya da null olmalıdır")
    process_name = record.get("process_name")
    if process_name is not None:
        process_name = _text(process_name, "process_name", 256, required=False) or None

    normalized.update({
        "protocol": protocol,
        **address_fields,
        "local_port": _port(record.get("local_port"), "local_port"),
        "remote_port": _port(record.get("remote_port"), "remote_port"),
        "status": (
            "" if record.get("status") is None
            else _text(record.get("status"), "status", 32, required=False).lower()
        ),
        "pid": pid,
        "process_name": process_name,
    })
    return normalized


class TelemetryStore:
    def __init__(self):
        self._lock = threading.RLock()
        self._events = deque(maxlen=MAX_EVENT_RECORDS)
        self._alerts = deque(maxlen=MAX_ALERT_RECORDS)
        self._agents = OrderedDict()
        self._detectors = OrderedDict()
        self._network_windows = OrderedDict()
        self._fired_alerts = OrderedDict()
        self._total_events = 0
        self._total_alerts = 0
        self._last_updated = None

    def ingest_batch(self, body: Any) -> dict:
        try:
            encoded_size = len(json.dumps(body, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError):
            raise TelemetryError(422, "Payload JSON biçimi geçersiz")
        if encoded_size > MAX_BODY_SIZE:
            raise TelemetryError(413, "Payload 1 MiB sınırını aşıyor")
        records = body if isinstance(body, list) else [body]
        if not records or len(records) > MAX_BATCH_SIZE:
            raise TelemetryError(422, f"Batch 1-{MAX_BATCH_SIZE} kayıt içermelidir")

        normalized = [_normalize_record(record) for record in records]
        alert_count = 0
        with self._lock:
            for record in normalized:
                alert_count += self._ingest_one(record)
        return {"accepted": len(normalized), "alerts": alert_count}

    def _touch_agent(self, record, now):
        agent_id = record["agent_id"]
        if agent_id not in self._agents and len(self._agents) >= MAX_AGENTS:
            evicted_id, _ = self._agents.popitem(last=False)
            self._detectors.pop(evicted_id, None)
            for key in [key for key in self._network_windows if key[0] == evicted_id]:
                self._network_windows.pop(key, None)
        agent = self._agents.setdefault(agent_id, {
            "agent_id": agent_id,
            "hostname": record["hostname"],
            "os": record["os"],
            "last_seen": None,
            "event_count": 0,
        })
        agent.update({
            "hostname": record["hostname"],
            "os": record["os"],
            "last_seen": now.isoformat(timespec="seconds"),
        })
        self._agents.move_to_end(agent_id)
        detector = self._detectors.get(agent_id)
        if detector is None:
            detector = Detector(state_limit=512)
            self._detectors[agent_id] = detector
        self._detectors.move_to_end(agent_id)
        return agent, detector

    def _ingest_one(self, record):
        now = datetime.now(timezone.utc)
        agent, detector = self._touch_agent(record, now)
        self._last_updated = now.isoformat(timespec="seconds")
        if record["event_type"] == "heartbeat":
            return 0

        event_time = record["timestamp_dt"]
        if record["event_type"] == "network":
            entry = {
                **{key: record[key] for key in (
                    "event_type", "agent_id", "hostname", "os", "protocol",
                    "local_ip", "local_port", "remote_ip", "remote_port",
                    "status", "pid", "process_name",
                )},
                "timestamp": event_time.isoformat(timespec="seconds"),
                "severity": "low",
                "event_name": "network_connection",
                "message": f'{record["protocol"]} {record["status"] or "connection"}',
                "alerts": [],
            }
            if entry["status"] in FAILED_STATUSES:
                entry["severity"] = "medium"
            new_alerts = self._network_rules(record, entry, event_time)
            entry["alerts"] = new_alerts
            entry["alert"] = bool(new_alerts)
        else:
            parsed = dict(record["parsed"])
            parsed.update({
                "timestamp": event_time.replace(tzinfo=None),
                "host": record["hostname"],
                "agent_id": record["agent_id"],
                "source_title": record["hostname"],
            })
            previous_rule_alert_ids = {id(item) for item in detector.rule_alerts}
            old_brute = {
                key: value["attempts"]
                for key, value in detector.brute_force_alarms.items()
            }
            detector.analyze(parsed)
            event_name = parsed.get("event") or "log_line"
            severity = LEVEL_SEVERITY.get(parsed.get("level"), "low")
            if is_suspicious(event_name) and event_name not in {
                "failed_login", "authentication_failure", "pam_authentication_failures",
            }:
                severity = max(severity, "medium", key=("low", "medium", "high", "critical").index)
            new_alerts = []
            if event_name in {
                "forbidden_access", "http_unauthorized", "http_internal_error",
                "http_unavailable", "possible_break_in", "windows_audit_failure",
                "windows_access_denied", "process_crash", "out_of_memory",
            }:
                new_alerts.append(self._add_alert(
                    record, event_time, event_name, severity,
                    parsed.get("message") or event_name, ip=parsed.get("ip"),
                ))
            for key, alarm in detector.brute_force_alarms.items():
                if alarm["attempts"] >= detector.threshold and old_brute.get(key, 0) < detector.threshold:
                    new_alerts.append(self._add_alert(
                        record, event_time, "credential_attack", "high",
                        f'{alarm["attempts"]} failed logins in the configured time window',
                        ip=key[1],
                    ))
            for alert in detector.rule_alerts:
                if id(alert) not in previous_rule_alert_ids:
                    new_alerts.append(self._add_alert(
                        record, event_time, alert["type"], alert["severity"],
                        alert["message"], ip=alert.get("ip"),
                    ))
            if new_alerts:
                severity_order = ("low", "medium", "high", "critical")
                severity = max(
                    [severity, *(alert["severity"] for alert in new_alerts)],
                    key=severity_order.index,
                )
            entry = {
                "event_type": "log_line",
                "agent_id": record["agent_id"],
                "hostname": record["hostname"],
                "os": record["os"],
                "timestamp": event_time.isoformat(timespec="seconds"),
                "protocol": None,
                "local_ip": None,
                "local_port": None,
                "remote_ip": parsed.get("ip"),
                "remote_port": parsed.get("port"),
                "pid": None,
                "process_name": parsed.get("component"),
                "status": None,
                "event_name": event_name,
                "severity": severity,
                "message": parsed.get("message") or record["line"],
                "line": record["line"],
                "log_type": record["log_type"],
                "alerts": new_alerts,
                "alert": bool(new_alerts),
            }

        self._events.append(entry)
        event_weight = record["parsed"].get("repeat", 1) if record["event_type"] == "log_line" else 1
        self._total_events += event_weight
        agent["event_count"] += event_weight
        return len(entry["alerts"])

    def _add_alert(self, record, timestamp, alert_type, severity, message, *, ip=None):
        alert = {
            "id": str(uuid4()),
            "agent_id": record["agent_id"],
            "hostname": record["hostname"],
            "timestamp": timestamp.isoformat(timespec="seconds"),
            "type": alert_type,
            "severity": severity,
            "ip": ip,
            "message": str(message)[:1000],
        }
        self._alerts.append(alert)
        self._total_alerts += 1
        return alert

    def _network_rules(self, record, entry, timestamp):
        remote_port = record["remote_port"]
        process = record["process_name"] or "unknown"
        common_key = (
            record["agent_id"], record["pid"], process,
            record["remote_ip"], record["protocol"],
        )
        new_alerts = []
        minute_bucket = int(timestamp.timestamp()) // 60

        if remote_port in SENSITIVE_REMOTE_PORTS:
            new_alert = self._deduplicated_network_alert(
                ("sensitive_port", common_key, remote_port, minute_bucket),
                record, timestamp, "sensitive_port_connection", "medium",
                f"Connection to sensitive remote port {remote_port}",
            )
            if new_alert:
                new_alerts.append(new_alert)

        if common_key not in self._network_windows:
            if len(self._network_windows) >= MAX_NETWORK_KEYS:
                self._network_windows.popitem(last=False)
            self._network_windows[common_key] = deque(maxlen=500)
        window = self._network_windows[common_key]
        self._network_windows.move_to_end(common_key)
        window.append((timestamp, record["status"]))
        while window and timestamp - window[0][0] > NETWORK_WINDOW:
            window.popleft()

        if len(window) >= CONNECTION_BURST_THRESHOLD:
            new_alert = self._deduplicated_network_alert(
                ("connection_burst", common_key, minute_bucket),
                record, timestamp, "connection_burst", "high",
                f"{len(window)} connections for the same process and remote IP in 60 seconds",
            )
            if new_alert:
                new_alerts.append(new_alert)
        failed_count = sum(status in FAILED_STATUSES for _, status in window)
        if failed_count >= FAILED_BURST_THRESHOLD:
            new_alert = self._deduplicated_network_alert(
                ("failed_burst", common_key, minute_bucket),
                record, timestamp, "failed_connection_burst", "high",
                f"{failed_count} failed or blocked connections in 60 seconds",
            )
            if new_alert:
                new_alerts.append(new_alert)
        if new_alerts:
            entry["severity"] = max(
                entry["severity"], *(alert["severity"] for alert in new_alerts),
                key=("low", "medium", "high", "critical").index,
            )
        return new_alerts

    def _deduplicated_network_alert(self, key, record, timestamp, alert_type, severity, message):
        if key in self._fired_alerts:
            self._fired_alerts.move_to_end(key)
            return None
        if len(self._fired_alerts) >= MAX_FIRED_KEYS:
            self._fired_alerts.popitem(last=False)
        self._fired_alerts[key] = timestamp
        return self._add_alert(
            record, timestamp, alert_type, severity, message, ip=record["remote_ip"],
        )

    def summary(self):
        now = datetime.now(timezone.utc)
        with self._lock:
            active = sum(
                now - datetime.fromisoformat(agent["last_seen"]) <= OFFLINE_AFTER
                for agent in self._agents.values()
            )
            return {
                "active_agents": active,
                "total_events": self._total_events,
                "telemetry_alerts": self._total_alerts,
                "last_updated": self._last_updated,
            }

    def events(self, *, agent_id=None, protocol=None, severity=None, search=None, limit=200):
        with self._lock:
            items = list(self._events)
        search_value = (search or "").casefold()
        filtered = [
            item for item in reversed(items)
            if (not agent_id or item["agent_id"] == agent_id)
            and (not protocol or item.get("protocol") == protocol.upper())
            and (not severity or item["severity"] == severity.lower())
            and (not search_value or search_value in json.dumps(item, ensure_ascii=False).casefold())
        ]
        return {"count": len(filtered), "items": filtered[:limit]}

    def agents(self):
        now = datetime.now(timezone.utc)
        with self._lock:
            items = []
            for agent in reversed(self._agents.values()):
                item = dict(agent)
                item["online"] = (
                    now - datetime.fromisoformat(agent["last_seen"]) <= OFFLINE_AFTER
                )
                item["status"] = "online" if item["online"] else "offline"
                items.append(item)
            return {"count": len(items), "items": items}
