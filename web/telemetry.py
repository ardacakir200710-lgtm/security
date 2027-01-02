"""Bounded, thread-safe storage and rule evaluation for endpoint telemetry."""

import json
import os
import sqlite3
import threading
from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from detector import (
    BAN_EVENTS, FAILED_EVENTS, LOGIN_HISTORY_EVENTS, Detector, is_suspicious, mitre_for_event,
)
from ip_utils import is_bannable_ip, is_public_ip, normalize_ip
from parser import parse_line
from parser.parser import PARSERS, timestamp_is_utc

from .analysis import SEVERITY_BY_LEVEL, is_reportable, score_finding
from .live_logs import default_source

MAX_BATCH_SIZE = 100
MAX_BODY_SIZE = 1024 * 1024
MAX_EVENT_RECORDS = 5000
MAX_ALERT_RECORDS = 1000
MAX_SEEN_EVENT_IDS = 10000
MAX_AGENTS = 250
MAX_NETWORK_KEYS = 5000
MAX_FIRED_KEYS = 2000
MAX_FINDINGS = 500
# Detay grafiğinde saklanan en fazla 24 saatlik beş dakikalık aralık sayısı.
MAX_ACTIVITIES = 50
MAX_HISTORY_INTERVALS = 288
ATTEMPT_INTERVAL_MINUTES = 5
# Artırılınca _migrate_database eski kayıtları bir kez yeni biçime çevirir.
SCHEMA_VERSION = 1
OFFLINE_AFTER = timedelta(seconds=45)
NETWORK_WINDOW = timedelta(seconds=60)
CONNECTION_BURST_THRESHOLD = 30
FAILED_BURST_THRESHOLD = 10
FAILED_STATUSES = frozenset({
    "failed", "error", "denied", "refused", "timeout", "blocked",
    "conn_refused", "unreachable",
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


def _utc_offset(value: Any):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not -1440 < value < 1440:
        raise TelemetryError(422, "utc_offset_minutes -1439 ile 1439 arasında tam sayı olmalıdır")
    return timezone(timedelta(minutes=value))


def _line_time(record) -> datetime:
    """Olayın log satırında yazan zamanını UTC olarak döndürür.

    Ajanın satırı okuduğu an kullanılsaydı, sonradan okunan eski bir dosyadaki saatlere
    yayılmış denemeler aynı anda olmuş gibi görünür ve sahte brute-force uyarısı üretirdi.
    """
    written = record["parsed"]["timestamp"]
    read_at = record["timestamp_dt"]
    # Saati bozuk bir cihazın 0001 veya 9999 gibi yılları pencere hesabını taşırır.
    if not 1971 <= written.year <= read_at.year + 1:
        return read_at
    if timestamp_is_utc(record["log_type"], record["line"]):
        return written.replace(tzinfo=timezone.utc)
    if record["utc_offset"] is not None:
        written = written.replace(tzinfo=record["utc_offset"])
    # Ajan saat dilimini bildirmediyse bu sunucuyla aynı dilimde olduğu varsayılır.
    return written.astimezone(timezone.utc)


def _event_search_text(item):
    fields = (
        "event_type", "agent_id", "hostname", "protocol", "local_ip",
        "local_port", "remote_ip", "remote_port", "pid", "process_name",
        "status", "event_name", "severity", "message", "line", "log_type", "source",
    )
    parts = [str(item.get(field) or "") for field in fields]
    for alert in item.get("alerts", ()):
        parts.extend((str(alert.get("type") or ""), str(alert.get("message") or "")))
    return " ".join(parts).casefold()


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
    if record.get("event_id") is not None:
        normalized["event_id"] = _text(record["event_id"], "event_id", 128)

    if kind == "heartbeat":
        return normalized

    if kind == "log_line":
        log_type = _text(record.get("log_type"), "log_type", 30).lower()
        if log_type not in PARSERS:
            raise TelemetryError(422, f"Desteklenmeyen log_type: {log_type}")
        source = record.get("source")
        source = default_source(log_type) if source is None else _text(source, "source", 60)
        line = record.get("line")
        if not isinstance(line, str) or len(line) > 16384:
            raise TelemetryError(422, "line en fazla 16384 karakterlik metin olmalıdır")
        line = line.strip()
        # Tanınmayan satır hata değildir: reddedilseydi aynı gruptaki geçerli kayıtlar da kaybolurdu.
        readable = line and not any(ord(char) < 32 and char != "\t" for char in line)
        normalized.update({
            "log_type": log_type, "source": source, "line": line,
            "parsed": parse_line(log_type, line) if readable else None,
            "utc_offset": _utc_offset(record.get("utc_offset_minutes")),
        })
        if normalized["parsed"] is not None:
            normalized["event_time"] = _line_time(normalized)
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
        "source": _text(record.get("source") or "Endpoint Telemetry", "source", 60),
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
    def __init__(self, db_path=None):
        self._lock = threading.RLock()
        self._events = deque(maxlen=MAX_EVENT_RECORDS)
        self._alerts = deque(maxlen=MAX_ALERT_RECORDS)
        self._event_ids = OrderedDict()
        self._agents = OrderedDict()
        self._detectors = OrderedDict()
        self._network_windows = OrderedDict()
        self._network_event_sequence = 0
        self._fired_alerts = OrderedDict()
        # (ajan, kaynak adı, adres, olay) -> canlı şüpheli davranış özeti.
        self._findings = OrderedDict()
        self._findings_version = 0
        self._changed_findings = OrderedDict()
        self._agent_sequence = 0
        self._finding_sequence = 0
        self._total_events = 0
        self._total_alerts = 0
        self._last_updated = None
        # Kaynak adı -> okunan ve tanınmayan satır sayıları, son kayıt zamanı.
        self._sources = {}
        if db_path is None:
            self._db_path = None
            self._db = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            self._db_path = os.fspath(db_path)
            parent = os.path.dirname(os.path.abspath(self._db_path))
            os.makedirs(parent, exist_ok=True)
            self._db = sqlite3.connect(self._db_path, check_same_thread=False)
            if os.name == "posix":
                os.chmod(self._db_path, 0o600)
        self._db.execute("PRAGMA busy_timeout = 5000")
        self._initialize_database()
        self._migrate_database()
        self._load_persisted_state()

    def _initialize_database(self):
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    event_id TEXT,
                    event_weight INTEGER NOT NULL,
                    event_json TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS telemetry_event_ids
                    ON telemetry_events(agent_id, event_id)
                    WHERE event_id IS NOT NULL;
                CREATE TABLE IF NOT EXISTS telemetry_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_agents (
                    agent_id TEXT PRIMARY KEY,
                    agent_json TEXT NOT NULL,
                    updated_order INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_findings (
                    finding_key TEXT PRIMARY KEY,
                    finding_json TEXT NOT NULL,
                    updated_order INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_sources (
                    title TEXT PRIMARY KEY,
                    event_count INTEGER NOT NULL,
                    unmatched_count INTEGER NOT NULL,
                    last_seen TEXT
                );
                CREATE TABLE IF NOT EXISTS telemetry_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)

    def _migrate_database(self):
        """Kaynak adı tutmayan eski kayıtları, log türünün varsayılan kaynağına bağlar."""
        with self._db:
            if self._db.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA_VERSION:
                return
            counts = {}
            for weight, event_json in self._db.execute(
                "SELECT event_weight, event_json FROM telemetry_events",
            ):
                event = json.loads(event_json)
                if event["event_type"] == "log_line":
                    title = default_source(event["log_type"])
                    count, last_seen = counts.get(title, (0, ""))
                    counts[title] = (count + weight, max(last_seen, event.get("received_at") or ""))
            self._db.executemany(
                "INSERT OR REPLACE INTO telemetry_sources VALUES (?, ?, 0, ?)",
                [(title, count, last_seen or None) for title, (count, last_seen) in counts.items()],
            )
            for old_key, in self._db.execute("SELECT finding_key FROM telemetry_findings").fetchall():
                agent_id, log_type, address, event_type = json.loads(old_key)
                self._db.execute(
                    "UPDATE telemetry_findings SET finding_key = ? WHERE finding_key = ?",
                    (json.dumps((agent_id, default_source(log_type), address, event_type),
                                ensure_ascii=False), old_key),
                )
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _load_persisted_state(self):
        with self._lock:
            for title, event_count, unmatched_count, last_seen in self._db.execute(
                "SELECT title, event_count, unmatched_count, last_seen FROM telemetry_sources",
            ):
                self._sources[title] = {
                    "event_count": event_count, "unmatched_count": unmatched_count, "last_seen": last_seen,
                }
            self._total_events = self._db.execute(
                "SELECT COALESCE(SUM(event_weight), 0) FROM telemetry_events",
            ).fetchone()[0]
            rows = self._db.execute(
                "SELECT event_json, event_weight FROM telemetry_events ORDER BY id DESC LIMIT ?",
                (MAX_EVENT_RECORDS,),
            ).fetchall()
            persisted_events = [
                (json.loads(event_json), event_weight)
                for event_json, event_weight in reversed(rows)
            ]
            self._events.extend(event for event, _ in persisted_events)

            self._total_alerts = self._db.execute(
                "SELECT COUNT(*) FROM telemetry_alerts",
            ).fetchone()[0]
            rows = self._db.execute(
                "SELECT alert_json FROM telemetry_alerts ORDER BY id DESC LIMIT ?",
                (MAX_ALERT_RECORDS,),
            ).fetchall()
            self._alerts.extend(json.loads(row[0]) for row in reversed(rows))

            rows = self._db.execute(
                "SELECT agent_id, agent_json, updated_order FROM telemetry_agents "
                "ORDER BY updated_order DESC LIMIT ?",
                (MAX_AGENTS,),
            ).fetchall()
            for agent_id, agent_json, order in reversed(rows):
                self._agents[agent_id] = json.loads(agent_json)
                self._agent_sequence = max(self._agent_sequence, order)

            rows = self._db.execute(
                "SELECT finding_key, finding_json, updated_order FROM telemetry_findings "
                "ORDER BY updated_order ASC",
            ).fetchall()
            for key, finding_json, order in rows:
                self._findings[tuple(json.loads(key))] = json.loads(finding_json)
                self._finding_sequence = max(self._finding_sequence, order)
            self._restore_finding_history(persisted_events)
            self._restore_login_history(persisted_events)

            rows = self._db.execute(
                "SELECT agent_id, event_id FROM telemetry_events "
                "WHERE event_id IS NOT NULL ORDER BY id DESC LIMIT ?",
                (MAX_SEEN_EVENT_IDS,),
            ).fetchall()
            for event_key in reversed(rows):
                self._event_ids[tuple(event_key)] = None
            metadata = self._db.execute(
                "SELECT value FROM telemetry_metadata WHERE key = 'last_updated'",
            ).fetchone()
            self._last_updated = metadata[0] if metadata else None

    def _restore_finding_history(self, events):
        """Önceki sürümlerde saklanan bulgulara yakın geçmişi olay kayıtlarından kurar."""
        missing = {
            key for key, finding in self._findings.items()
            if key[3] != "failed_login" and "history" not in finding
        }
        changed = set()
        for event, weight in events:
            if not missing or event.get("event_type") != "log_line":
                continue
            parsed = parse_line(event["log_type"], event.get("line", ""))
            if parsed is None:
                continue

            source = event.get("source") or default_source(event["log_type"])
            address = parsed.get("ip") or parsed.get("remote_host")
            keys = set()
            parsed_event = parsed.get("event")
            if is_suspicious(parsed_event):
                event_type = "failed_login" if parsed_event in FAILED_EVENTS else parsed_event
                keys.add((event["agent_id"], source, address, event_type))
            for alert in event.get("alerts", []):
                keys.add((
                    event["agent_id"], source,
                    alert.get("ip") or address, alert["type"],
                ))

            event_time = datetime.fromisoformat(event["timestamp"])
            for key in keys & missing:
                self._record_interval(self._findings[key], "history", event_time, weight)
                changed.add(key)

        if changed:
            self._changed_findings.update((key, None) for key in changed)
            with self._db:
                self._persist_changed_findings()

    def _restore_login_history(self, events):
        """24 saatlik giriş kuralları sunucu yeniden başlayınca sıfırdan saymaz."""
        for event, _ in events:
            if event.get("event_name") not in LOGIN_HISTORY_EVENTS:
                continue
            parsed = parse_line(event["log_type"], event.get("line", ""))
            if parsed:
                timestamp = datetime.fromisoformat(event["timestamp"]).replace(tzinfo=None)
                self._detector_for(event["agent_id"]).remember_login({**parsed, "timestamp": timestamp})

    def close(self):
        with self._lock:
            self._db.close()

    def _persist_agent(self, agent_id, agent):
        self._db.execute(
            "INSERT INTO telemetry_agents(agent_id, agent_json, updated_order) "
            "VALUES (?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET "
            "agent_json = excluded.agent_json, updated_order = excluded.updated_order",
            (agent_id, json.dumps(agent, ensure_ascii=False), self._agent_sequence),
        )

    def _count_source(self, title, now, *, events=0, unmatched=0):
        source = self._sources.setdefault(
            title, {"event_count": 0, "unmatched_count": 0, "last_seen": None})
        source["event_count"] += events
        source["unmatched_count"] += unmatched
        source["last_seen"] = now.isoformat(timespec="seconds")
        self._db.execute(
            "INSERT OR REPLACE INTO telemetry_sources VALUES (?, ?, ?, ?)",
            (title, source["event_count"], source["unmatched_count"], source["last_seen"]),
        )

    def source_stats(self):
        with self._lock:
            return {title: dict(source) for title, source in self._sources.items()}

    def forget_source(self, title):
        """Silinen kaynağın sayacını kaldırır; olay ve bulgu geçmişi korunur."""
        with self._lock, self._db:
            self._sources.pop(title, None)
            self._db.execute("DELETE FROM telemetry_sources WHERE title = ?", (title,))

    def _persist_last_updated(self):
        self._db.execute(
            "INSERT INTO telemetry_metadata(key, value) VALUES ('last_updated', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (self._last_updated,),
        )

    def _persist_changed_findings(self):
        for key in self._changed_findings:
            self._finding_sequence += 1
            self._db.execute(
                "INSERT INTO telemetry_findings(finding_key, finding_json, updated_order) "
                "VALUES (?, ?, ?) ON CONFLICT(finding_key) DO UPDATE SET "
                "finding_json = excluded.finding_json, updated_order = excluded.updated_order",
                (
                    json.dumps(key, ensure_ascii=False),
                    json.dumps(self._findings[key], ensure_ascii=False),
                    self._finding_sequence,
                ),
            )
        self._changed_findings.clear()

    def ingest_batch(self, body: Any, *, include_new_alerts=False) -> dict:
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
        accepted = 0
        with self._lock:
            with self._db:
                for record in normalized:
                    event_id = record.get("event_id")
                    event_key = (record["agent_id"], event_id)
                    if event_id and record["event_type"] != "heartbeat":
                        if event_key in self._event_ids:
                            self._event_ids.move_to_end(event_key)
                            continue
                        if self._db.execute(
                            "SELECT 1 FROM telemetry_events WHERE agent_id = ? AND event_id = ?",
                            event_key,
                        ).fetchone():
                            continue
                    alert_count += self._ingest_one(record)
                    accepted += 1
                    if event_id and record["event_type"] != "heartbeat":
                        if len(self._event_ids) >= MAX_SEEN_EVENT_IDS:
                            self._event_ids.popitem(last=False)
                        self._event_ids[event_key] = None
            new_alerts = list(self._alerts)[-alert_count:] if alert_count else []
        result = {
            "accepted": accepted,
            "duplicates": len(normalized) - accepted,
            "alerts": alert_count,
        }
        if include_new_alerts:
            result["new_alerts"] = new_alerts
        return result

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
        self._agent_sequence += 1
        return agent, self._detector_for(agent_id)

    def _detector_for(self, agent_id):
        detector = self._detectors.get(agent_id)
        if detector is None:
            detector = self._detectors[agent_id] = Detector(state_limit=1024)
        self._detectors.move_to_end(agent_id)
        return detector

    def _ingest_one(self, record):
        now = datetime.now(timezone.utc)
        agent, detector = self._touch_agent(record, now)
        self._last_updated = now.isoformat(timespec="seconds")
        if record["event_type"] == "heartbeat":
            self._persist_agent(record["agent_id"], agent)
            self._persist_last_updated()
            return 0

        if record["event_type"] == "log_line" and record["parsed"] is None:
            # Satırın içeriği saklanmaz; yalnızca kaç satırın tanınmadığı gösterilir.
            self._count_source(record["source"], now, unmatched=1)
            self._persist_agent(record["agent_id"], agent)
            self._persist_last_updated()
            return 0

        # Ağ olaylarında zaman, ajanın bağlantıyı gördüğü andır; log satırlarında satırda yazandır.
        event_time = record.get("event_time", record["timestamp_dt"])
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
            self._update_findings(record, parsed, detector, event_time)
            self._persist_changed_findings()
            event_name = parsed.get("event") or "log_line"
            severity = LEVEL_SEVERITY.get(parsed.get("level"), "low")
            if is_suspicious(event_name) and event_name not in {
                "failed_login", "authentication_failure", "pam_authentication_failures",
            }:
                severity = max(severity, "medium", key=("low", "medium", "high", "critical").index)
            new_alerts = []
            if event_name in {
                "windows_audit_failure", "windows_access_denied",
                "process_crash", "out_of_memory",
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
                "source": record["source"],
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
                "source": record["source"],
                "alerts": new_alerts,
                "alert": bool(new_alerts),
            }

        entry["received_at"] = now.isoformat(timespec="seconds")
        self._events.append(entry)
        event_weight = record["parsed"].get("repeat", 1) if record["event_type"] == "log_line" else 1
        self._total_events += event_weight
        if record["event_type"] == "log_line":
            self._count_source(record["source"], now, events=event_weight)
        agent["event_count"] += event_weight
        self._db.execute(
            "INSERT INTO telemetry_events(agent_id, event_id, event_weight, event_json) "
            "VALUES (?, ?, ?, ?)",
            (
                record["agent_id"], record.get("event_id"), event_weight,
                json.dumps(entry, ensure_ascii=False),
            ),
        )
        self._persist_agent(record["agent_id"], agent)
        self._persist_last_updated()
        return len(entry["alerts"])

    def _update_findings(self, record, parsed, detector, event_time):
        """Şüpheli olayı ve tetiklenen kuralları canlı bulgu özetlerine işler."""
        event = parsed.get("event")
        address = parsed.get("ip") or parsed.get("remote_host")
        repeat = parsed.get("repeat", 1)
        if is_suspicious(event):
            event_type = "failed_login" if event in FAILED_EVENTS else event
            finding = self._touch_finding(
                record, event_type, parsed, address, event_time,
                parsed.get("message") or record["line"],
            )
            finding["count"] += repeat
            finding["base_severity"] = SEVERITY_BY_LEVEL.get(parsed.get("level"), "medium")
            if event_type == "failed_login":
                self._record_attempt(finding, parsed, event_time, repeat)
                alarm = detector.brute_force_alarms.get((parsed["service"], address))
                if alarm:
                    finding["type"] = "BRUTE_FORCE"
                    finding["base_severity"] = alarm["severity"]
                    finding["attempts_in_window"] = alarm["attempts"]
                    finding["window_seconds"] = int(detector.window.total_seconds())
            self._changed_findings[(
                record["agent_id"], record["source"], address, event_type,
            )] = None
        for alert in detector.triggered_rules:
            finding = self._touch_finding(
                record, alert["type"], parsed, alert["ip"] or alert["remote_host"],
                event_time, alert["message"], ip=alert["ip"],
            )
            finding["count"] = max(finding["count"], alert["count"])
            # Kural uyarılarının önemi ve puanı kuralın kendisinde tanımlıdır.
            finding["severity"] = alert["severity"]
            finding["risk_score"] = alert["risk_score"]
            self._changed_findings[(
                record["agent_id"], record["source"],
                alert["ip"] or alert["remote_host"], alert["type"],
            )] = None

    @staticmethod
    def _record_attempt(finding, parsed, event_time, repeat):
        """Brute-force detayındaki grafik ve aktivite tablosu için denemeyi saklar."""
        TelemetryStore._record_interval(finding, "attempts", event_time, repeat)
        activities = finding.setdefault("activities", [])
        activities.append({
            "timestamp": event_time.isoformat(timespec="seconds"),
            "username": parsed.get("username"),
            "attempts": repeat,
            "message": str(parsed.get("message") or "")[:300],
        })
        del activities[:-MAX_ACTIVITIES]

    @staticmethod
    def _record_interval(finding, field, event_time, repeat):
        start = event_time.replace(
            minute=event_time.minute // ATTEMPT_INTERVAL_MINUTES * ATTEMPT_INTERVAL_MINUTES,
            second=0, microsecond=0,
        ).isoformat()
        intervals = finding.setdefault(field, {})
        intervals[start] = intervals.get(start, 0) + repeat
        if len(intervals) > MAX_HISTORY_INTERVALS:
            del intervals[min(intervals)]

    def _touch_finding(self, record, event_type, parsed, address, event_time, message, **extra):
        key = (record["agent_id"], record["source"], address, event_type)
        finding = self._findings.get(key)
        if finding is None:
            if len(self._findings) >= MAX_FINDINGS:
                evicted_key, _ = self._findings.popitem(last=False)
                self._changed_findings.pop(evicted_key, None)
                self._db.execute(
                    "DELETE FROM telemetry_findings WHERE finding_key = ?",
                    (json.dumps(evicted_key, ensure_ascii=False),),
                )
            finding = self._findings[key] = {
                "type": event_type,
                "mitre": mitre_for_event(event_type),
                "source": record["source"],
                "log_type": record["log_type"],
                "service": parsed["service"],
                "ip": parsed.get("ip"),
                "remote_host": address,
                "count": 0,
                "live": True,
                "agent_id": record["agent_id"],
            }
        # Eski bir dosya sonradan okunabilir; "son alarm" zamanı geriye gitmez.
        finding.update({
            "timestamp": max(finding.get("timestamp", ""), event_time.isoformat(timespec="seconds")),
            "message": str(message)[:1000],
            **extra,
        })
        if event_type != "failed_login":
            self._record_interval(finding, "history", event_time, parsed.get("repeat", 1))
        self._findings.move_to_end(key)
        self._findings_version += 1
        self._changed_findings[key] = None
        return finding

    @property
    def findings_version(self):
        with self._lock:
            return self._findings_version

    def findings(self):
        """Canlı bulguları ve kesin kural bulgularına dayanan ban önerilerini döndürür."""
        with self._lock:
            entries = [
                (key, {
                    **finding,
                    "attempts": dict(finding.get("attempts", {})),
                    "activities": list(finding.get("activities", [])),
                    **({"history": dict(finding["history"])} if "history" in finding else {}),
                })
                for key, finding in reversed(self._findings.items())
            ]
        event_types = {}
        for (agent_id, source, address, event_type), _ in entries:
            event_types.setdefault((agent_id, source, address), set()).add(event_type)
        items = []
        recommendations = []
        for key, item in entries:
            base_severity = item.pop("base_severity", None)
            related = event_types[key[:3]]
            if not is_reportable(key[3], item["count"], related, item["type"] == "BRUTE_FORCE"):
                continue
            if "risk_score" not in item:
                # Kullanıcının eklediği kaynak, kendi log türünün güvenilirliğiyle puanlanır.
                reliability_title = default_source(item["log_type"]) if "log_type" in item else item["source"]
                item["risk_score"], item["severity"] = score_finding(
                    base_severity, item["count"], reliability_title, len(related),
                )
            attempts, activities = item.pop("attempts"), item.pop("activities")
            history = attempts if key[3] == "failed_login" else item.pop("history", {})
            item["history_by_interval"] = [
                {"start": start, "minutes": ATTEMPT_INTERVAL_MINUTES, "count": count}
                for start, count in sorted(history.items())
            ]
            if key[3] == "failed_login":
                item["attempts_by_interval"] = item["history_by_interval"]
            if item["type"] == "BRUTE_FORCE":
                item["activities"] = sorted(activities, key=lambda activity: activity["timestamp"])
            # İç ağ adreslerini banlamak kendi sistemlerimizi keser.
            if item["type"] in BAN_EVENTS and is_public_ip(item["ip"]):
                reason = (
                    f"Brute-force ({item['source']}): {item['window_seconds']} sn içinde "
                    f"{item['attempts_in_window']} deneme"
                    if item["type"] == "BRUTE_FORCE" else f"{item['message']} ({item['source']})"
                )
                recommendations.append({
                    "ip": item["ip"], "confirmed": True, "score": 0.0, "reasons": [reason],
                })
            items.append(item)
        return {"count": len(items), "items": items, "ban_recommendations": recommendations}

    def _add_alert(self, record, timestamp, alert_type, severity, message, *, ip=None):
        alert = {
            "id": str(uuid4()),
            "agent_id": record["agent_id"],
            "hostname": record["hostname"],
            "source": record["source"],
            "timestamp": timestamp.isoformat(timespec="seconds"),
            "type": alert_type,
            "severity": severity,
            "ip": ip,
            "message": str(message)[:1000],
        }
        self._alerts.append(alert)
        self._total_alerts += 1
        self._db.execute(
            "INSERT INTO telemetry_alerts(alert_json) VALUES (?)",
            (json.dumps(alert, ensure_ascii=False),),
        )
        return alert

    def _network_rules(self, record, entry, timestamp):
        # Yerel servislerin (ajanın kendisi dahil) loopback bağlantıları saldırı göstergesi değildir.
        if not is_bannable_ip(record["remote_ip"]):
            return []
        process = record["process_name"] or "unknown"
        common_key = (
            record["agent_id"], record["pid"], process,
            record["remote_ip"], record["protocol"],
        )
        connection_key = (
            record["local_ip"], record["local_port"],
            record["remote_ip"], record["remote_port"], record["protocol"],
        )
        new_alerts = []
        minute_bucket = int(timestamp.timestamp()) // 60

        if common_key not in self._network_windows:
            if len(self._network_windows) >= MAX_NETWORK_KEYS:
                self._network_windows.popitem(last=False)
            self._network_windows[common_key] = []
        window = self._network_windows[common_key]
        self._network_windows.move_to_end(common_key)
        if record["status"] != "closed":
            self._network_event_sequence += 1
            event = (
                timestamp, self._network_event_sequence,
                connection_key, record["status"],
            )
            window.insert(bisect_right(window, event), event)
        cutoff = timestamp - NETWORK_WINDOW
        first_in_window = bisect_left(window, (cutoff, -1))
        del window[:first_in_window]
        if len(window) > 500:
            del window[:len(window) - 500]
        active_window = [event for event in window if event[0] <= timestamp]

        connection_count = len({key for _, _, key, _ in active_window})
        if connection_count >= CONNECTION_BURST_THRESHOLD:
            new_alert = self._deduplicated_network_alert(
                ("connection_burst", common_key, minute_bucket),
                record, timestamp, "connection_burst", "high",
                f"{connection_count} connections for the same process and remote IP in 60 seconds",
            )
            if new_alert:
                new_alerts.append(new_alert)
        failed_count = len({
            key for _, _, key, status in active_window if status in FAILED_STATUSES
        })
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

    def events(
        self, *, agent_id=None, event_type=None, protocol=None,
        severity=None, search=None, limit=200,
    ):
        with self._lock:
            items = list(self._events)
        search_value = (search or "").casefold()
        filtered = [
            item for item in reversed(items)
            if (not agent_id or item["agent_id"] == agent_id)
            and (not event_type or item["event_type"] == event_type)
            and (not protocol or item.get("protocol") == protocol.upper())
            and (not severity or item["severity"] == severity.lower())
            and (not search_value or search_value in _event_search_text(item))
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
