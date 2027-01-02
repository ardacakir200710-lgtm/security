#!/usr/bin/env python3
"""Small cross-platform Sentinel telemetry collector."""

import argparse
import json
import math
import os
import platform
import queue
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from itertools import islice
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

try:
    import psutil
except ImportError:
    psutil = None

API_PATH = "/api/telemetry/ingest"
FAILED_HTTP_CODES = range(500, 600)
MAX_REQUEST_BODY_BYTES = 1024 * 1024
MAX_REQUEST_RECORDS = 100
MAX_PENDING_EVENTS = 2000
_NETWORK_ACCESS_WARNING_ACTIVE = False


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def utc_offset_minutes():
    """Çoğu log satırı saat dilimi yazmaz; sunucu yerel saati bu farkla UTC'ye çevirir."""
    return int(datetime.now().astimezone().utcoffset().total_seconds() // 60)


def agent_identity(agent_id=None):
    return {
        "agent_id": agent_id or f"{socket.gethostname()}-{platform.system().lower()}",
        "hostname": socket.gethostname()[:255],
        "os": f"{platform.system()} {platform.release()}"[:80],
    }


def parse_log_file_spec(value):
    log_type, separator, path = value.partition("=")
    if not separator or not log_type.strip() or not path.strip():
        raise argparse.ArgumentTypeError("Log dosyası TYPE=PATH biçiminde olmalı")
    if log_type.lower() not in {
        "ssh", "apache", "linux", "auth", "journal",
        "hdfs", "windows", "android", "bgl",
    }:
        raise argparse.ArgumentTypeError(f"Desteklenmeyen log türü: {log_type}")
    return log_type.lower(), Path(path).expanduser()


def parse_log_source_spec(value):
    title, separator, spec = value.partition("=")
    if not separator or not title.strip():
        raise argparse.ArgumentTypeError("Log kaynağı AD=TYPE=PATH biçiminde olmalı")
    return (title.strip(), *parse_log_file_spec(spec))


class LogTailer:
    """Poll a file from EOF and reopen it safely after rotation or truncation."""

    def __init__(self, log_type, path, *, from_start=False, source=None):
        self.log_type = log_type
        self.source = source
        self.path = Path(path)
        self.from_start = from_start
        self.handle = None
        self.identity = None
        self.offset = 0
        self.started = False
        self.missing = False

    def close(self):
        if self.handle:
            self.handle.close()
        self.handle = None
        self.identity = None
        self.offset = 0

    def _open(self, identity, size):
        self.close()
        self.handle = self.path.open("rb")
        self.identity = identity
        self.offset = 0 if self.from_start or self.started or self.missing else size
        self.handle.seek(self.offset)
        self.from_start = False
        self.started = True
        self.missing = False

    def poll(self, max_lines=MAX_PENDING_EVENTS):
        if max_lines < 1:
            return []
        was_missing = self.missing
        try:
            stat = self.path.stat()
            identity = (stat.st_dev, stat.st_ino)
            if self.handle is None or identity != self.identity or stat.st_size < self.offset:
                self._open(identity, stat.st_size)
        except FileNotFoundError:
            self.close()
            if not self.missing:
                print(f"{self.path}: log dosyası bulunamadı; yeniden denenecek.", file=sys.stderr)
            self.missing = True
            return []

        if was_missing and not self.missing:
            print(f"{self.path}: log dosyası bulundu; takip başladı.", file=sys.stderr)
        lines = []
        while len(lines) < max_lines:
            start = self.handle.tell()
            raw = self.handle.readline(16385)
            if not raw:
                break
            if len(raw) > 16384:
                while raw and not raw.endswith((b"\n", b"\r")):
                    raw = self.handle.readline(16385)
                self.offset = self.handle.tell()
                print(f"{self.path}: 16384 baytı aşan satır atlandı", file=sys.stderr)
                continue
            if not raw.endswith((b"\n", b"\r")):
                self.handle.seek(start)
                break
            self.offset = self.handle.tell()
            line = raw.decode("utf-8", errors="replace").strip()
            if line:
                item = {
                    "event_type": "log_line",
                    "log_type": self.log_type,
                    "line": line[:16384],
                    "timestamp": utc_now(),
                    "utc_offset_minutes": utc_offset_minutes(),
                }
                if self.source:
                    item["source"] = self.source
                lines.append(item)
        return lines


class ManagedSources:
    """Panelden eklenen kaynakların listesini izler; yeniden başlatma gerekmez."""

    def __init__(self, path):
        self.path = Path(path)
        self.signature = None
        self.tailers = {}

    def refresh(self):
        try:
            stat = self.path.stat()
            signature = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
            if signature == self.signature:
                return
            items = json.loads(self.path.read_text(encoding="utf-8"))
            wanted = {
                item["id"]: (item["log_type"], item["path"], item["title"]) for item in items
            }
        except FileNotFoundError:
            signature, wanted = None, {}
        except (OSError, ValueError, TypeError, KeyError) as exc:
            # Okunamayan liste mevcut takibi durdurmaz.
            print(f"Log kaynakları okunamadı: {exc}", file=sys.stderr)
            self.signature = signature
            return
        self.signature = signature
        for source_id in [key for key in self.tailers if key not in wanted]:
            self.tailers.pop(source_id).close()
        for source_id, (log_type, path, title) in wanted.items():
            if source_id not in self.tailers:
                self.tailers[source_id] = LogTailer(log_type, path, source=title)

    def close(self):
        for tailer in self.tailers.values():
            tailer.close()


class JournalctlTailer:
    """Read new Linux journal entries in journalctl's parseable short-ISO format."""

    def __init__(self):
        try:
            self.process = subprocess.Popen(
                [
                    "journalctl", "--follow", "--lines=0",
                    "--output=short-iso-precise", "--no-pager",
                ],
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise RuntimeError(f"journalctl başlatılamadı: {exc}") from exc
        if self.process.stdout is None:
            self.process.terminate()
            raise RuntimeError("journalctl stdout akışı açılamadı")
        self.pending = queue.Queue(maxsize=MAX_PENDING_EVENTS)
        self.reader_error = None
        self.reader = threading.Thread(target=self._read_lines, daemon=True)
        self.reader.start()

    def _read_lines(self):
        try:
            for line in self.process.stdout:
                self.pending.put(line.rstrip("\r\n"))
        except OSError as exc:
            self.reader_error = exc

    def poll(self):
        lines = []
        while True:
            try:
                line = self.pending.get_nowait()
            except queue.Empty:
                break
            if len(line) > 16384:
                print("journald: 16384 baytı aşan satır atlandı", file=sys.stderr)
                continue
            if line:
                lines.append({
                    "event_type": "log_line",
                    "log_type": "journal",
                    "line": line,
                    "timestamp": utc_now(),
                })
        if self.reader_error is not None:
            raise RuntimeError(f"journalctl çıktısı okunamadı: {self.reader_error}")
        if self.process.poll() is not None and not self.reader.is_alive():
            raise RuntimeError(f"journalctl beklenmedik biçimde durdu (kod {self.process.returncode})")
        return lines

    def close(self):
        if self.process.poll() is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        while self.reader.is_alive():
            try:
                self.pending.get(timeout=0.05)
            except queue.Empty:
                pass
            self.reader.join(timeout=0.05)
        if self.process.stdout:
            self.process.stdout.close()


def _address_parts(address):
    if not address:
        return None, None
    try:
        return address.ip, int(address.port)
    except AttributeError:
        return address[0], int(address[1])


def collect_network_events(metadata, previous=None):
    global _NETWORK_ACCESS_WARNING_ACTIVE
    if psutil is None:
        raise RuntimeError("psutil eksik. agent/requirements.txt paketlerini kurun.")
    previous = previous if previous is not None else {}
    current = {}
    events = []
    inaccessible_pids = set()
    for process in psutil.process_iter(["pid", "name"]):
        process_info = process.info
        process_pid = process_info.get("pid")
        try:
            connections = process.net_connections(kind="inet")
        except psutil.AccessDenied:
            if process_pid is not None:
                inaccessible_pids.add(process_pid)
            continue
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except OSError:
            if process_pid is not None:
                inaccessible_pids.add(process_pid)
            continue

        process_name = process_info.get("name")
        for connection in connections:
            local_ip, local_port = _address_parts(connection.laddr)
            remote_ip, remote_port = _address_parts(connection.raddr)
            if not local_ip or not remote_ip or remote_port is None:
                continue
            connection_pid = getattr(connection, "pid", None)
            pid = connection_pid if connection_pid is not None else process_pid
            protocol = "TCP" if connection.type == socket.SOCK_STREAM else "UDP"
            status = connection.status or "active"
            key = (protocol, local_ip, local_port, remote_ip, remote_port, pid)
            event = {
                **metadata,
                "event_type": "network",
                "timestamp": utc_now(),
                "protocol": protocol,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": status,
                "pid": pid,
                "process_name": process_name,
            }
            fingerprint = (status, process_name)
            current[key] = (fingerprint, event)
            if previous.get(key, (None, None))[0] != fingerprint:
                events.append(event)

    for key, (fingerprint, old_event) in previous.items():
        if key not in current:
            if key[-1] in inaccessible_pids:
                current[key] = (fingerprint, old_event)
                continue
            closed = dict(old_event)
            closed.update({"timestamp": utc_now(), "status": "closed"})
            events.append(closed)
    if inaccessible_pids and not _NETWORK_ACCESS_WARNING_ACTIVE:
        print(
            "Ağ görünürlüğü sınırlı: erişim izni olmayan süreçler atlandı; "
            "erişilebilir süreçler izlenmeye devam ediyor.",
            file=sys.stderr,
        )
    _NETWORK_ACCESS_WARNING_ACTIVE = bool(inaccessible_pids)
    previous.clear()
    previous.update(current)
    return events, previous


def build_simulated_events(metadata, now=None):
    timestamp = now or utc_now()
    return [
        {
            **metadata,
            "event_type": "log_line",
            "timestamp": timestamp,
            "log_type": "ssh",
            "line": (
                "Dec 30 12:00:00 sentinel-demo sshd[100]: "
                "Failed password for demo from 192.0.2.10 port 22 ssh2"
            ),
        },
        {
            **metadata,
            "event_type": "network",
            "timestamp": timestamp,
            "protocol": "TCP",
            "local_ip": "127.0.0.1",
            "local_port": 51000,
            "remote_ip": "198.51.100.10",
            "remote_port": 22,
            "status": "SYN_SENT",
            "pid": os.getpid(),
            "process_name": "sentinel-simulator",
        },
        {**metadata, "event_type": "heartbeat", "timestamp": timestamp},
    ]


class IngestClient:
    def __init__(self, endpoint, api_key, *, attempts=3, timeout=5):
        if attempts < 1:
            raise ValueError("Gönderim denemesi en az 1 olmalıdır")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Gönderim zaman aşımı sonlu ve sıfırdan büyük olmalıdır")
        self.endpoint = endpoint.rstrip("/") + API_PATH
        self.api_key = api_key
        self.attempts = attempts
        self.timeout = timeout

    def send(self, events):
        if not events:
            return
        payload = []
        for event in events:
            item = dict(event)
            if item.get("event_type") != "heartbeat" and not item.get("event_id"):
                item["event_id"] = uuid4().hex
            payload.append(item)
        batches = []
        current_batch = []
        current_size = 2
        for item in payload:
            encoded_item = json.dumps(item, ensure_ascii=False).encode("utf-8")
            added_size = len(encoded_item) + bool(current_batch)
            if current_batch and (
                current_size + added_size > MAX_REQUEST_BODY_BYTES
                or len(current_batch) >= MAX_REQUEST_RECORDS
            ):
                batches.append(current_batch)
                current_batch = []
                current_size = 2
                added_size = len(encoded_item)
            if current_size + added_size > MAX_REQUEST_BODY_BYTES:
                raise ValueError("Tek telemetri kaydı 1 MiB boyut sınırını aşıyor")
            current_batch.append(encoded_item)
            current_size += added_size
        if current_batch:
            batches.append(current_batch)

        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key,
        }
        for batch in batches:
            body = b"[" + b",".join(batch) + b"]"
            request = urllib.request.Request(
                self.endpoint, data=body, headers=headers, method="POST",
            )
            for attempt in range(self.attempts):
                try:
                    with urllib.request.urlopen(request, timeout=self.timeout) as response:
                        response.read()
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code not in FAILED_HTTP_CODES or attempt + 1 == self.attempts:
                        raise
                    exc.close()
                except (urllib.error.URLError, TimeoutError, OSError):
                    if attempt + 1 == self.attempts:
                        raise
                time.sleep(2 ** attempt)


def make_argument_parser():
    parser = argparse.ArgumentParser(description="Sentinel SOC endpoint telemetry agent")
    parser.add_argument("--api-url", default="http://127.0.0.1:8080")
    parser.add_argument("--api-key", default=os.environ.get("SENTINEL_TELEMETRY_API_KEY", ""))
    parser.add_argument("--agent-id")
    parser.add_argument("--log-tail", action="store_true", help="Log dosyalarını yeni satırlar için izle")
    parser.add_argument("--log-file", action="append", type=parse_log_file_spec, default=[], metavar="TYPE=PATH")
    parser.add_argument(
        "--log-source", action="append", type=parse_log_source_spec, default=[], metavar="AD=TYPE=PATH",
        help="--log-file gibidir; kayıtlar panelde verilen adla gösterilir",
    )
    parser.add_argument("--sources-file", type=Path, help="Panelden eklenen kaynakların JSON listesi")
    parser.add_argument("--from-start", action="store_true", help="Log dosyalarını baştan oku (varsayılan: EOF)")
    parser.add_argument("--network", action="store_true", help="Yeni/değişen TCP/UDP bağlantılarını izle")
    parser.add_argument(
        "--journalctl", action="store_true",
        help="Linux journald kayıtlarını journalctl ile canlı izle",
    )
    parser.add_argument("--network-interval", type=float, default=5.0)
    parser.add_argument("--heartbeat-interval", type=float, default=20.0)
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument("--simulate", action="store_true", help="Sentinel demo log ve ağ olayları üret")
    parser.add_argument("--once", action="store_true", help="Tek toplama döngüsünden sonra çık")
    return parser


def run(args):
    if not args.api_key:
        raise SystemExit("API anahtarı gerekli: --api-key veya SENTINEL_TELEMETRY_API_KEY")
    journalctl_enabled = getattr(args, "journalctl", False)
    log_sources = getattr(args, "log_source", [])
    sources_file = getattr(args, "sources_file", None)
    if not args.simulate and not (args.log_tail or args.network or journalctl_enabled or sources_file):
        raise SystemExit(
            "En az bir mod seçin: --log-tail, --journalctl, --network, --sources-file veya --simulate"
        )
    if args.log_tail and not (args.log_file or log_sources):
        raise SystemExit("--log-tail için en az bir --log-file TYPE=PATH gerekir")
    if args.batch_size < 1 or args.batch_size > 100:
        raise SystemExit("--batch-size 1-100 arasında olmalıdır")
    if (
        not math.isfinite(args.network_interval)
        or not math.isfinite(args.heartbeat_interval)
        or args.network_interval <= 0
        or args.heartbeat_interval <= 0
    ):
        raise SystemExit("Aralıklar sıfırdan büyük olmalıdır")

    metadata = agent_identity(args.agent_id)
    client = IngestClient(args.api_url, args.api_key)
    if args.simulate:
        client.send(build_simulated_events(metadata))
        print("Simülasyon telemetrisi gönderildi.")
        return

    tailers = [
        LogTailer(log_type, path, from_start=args.from_start)
        for log_type, path in args.log_file
    ] + [
        LogTailer(log_type, path, from_start=args.from_start, source=title)
        for title, log_type, path in log_sources
    ] if args.log_tail else []
    managed = ManagedSources(sources_file) if sources_file else None
    journal_tailer = None
    if journalctl_enabled:
        try:
            journal_tailer = JournalctlTailer()
        except RuntimeError as exc:
            print(
                f"Journald başlatılamadı; diğer telemetri kaynakları sürecek: {exc}",
                file=sys.stderr,
            )
    network_enabled = args.network
    if network_enabled and psutil is None:
        print(
            "Ağ telemetrisi devre dışı: psutil kurulu değil; heartbeat ve log izleme sürecek.",
            file=sys.stderr,
        )
        network_enabled = False
    previous_connections = {}
    next_network = 0.0
    next_heartbeat = 0.0
    next_flush = 0.0
    pending = deque()
    dropped_events = 0
    tailer_errors = {}

    def enqueue(event):
        nonlocal dropped_events
        if len(pending) >= MAX_PENDING_EVENTS:
            pending.popleft()
            dropped_events += 1
        queued_event = dict(event)
        if queued_event.get("event_type") != "heartbeat" and not queued_event.get("event_id"):
            queued_event["event_id"] = uuid4().hex
        pending.append(queued_event)

    def flush_batch():
        nonlocal dropped_events
        batch = list(islice(pending, args.batch_size))
        if dropped_events:
            print(
                f"Gönderim kuyruğu doldu; {dropped_events} eski olay düşürüldü.",
                file=sys.stderr,
            )
            dropped_events = 0
        try:
            client.send(batch)
        except urllib.error.HTTPError as exc:
            detail = exc.read(512).decode("utf-8", errors="replace").strip()
            suffix = f": {detail}" if detail else ""
            print(
                f"Telemetry batch reddedildi: HTTP {exc.code}{suffix}",
                file=sys.stderr,
            )
            if 400 <= exc.code < 500:
                for _ in batch:
                    pending.popleft()
                return True
            return False
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"Telemetry gönderimi ertelendi: {exc}", file=sys.stderr)
            return False
        for _ in batch:
            pending.popleft()
        return True

    try:
        while True:
            if managed:
                managed.refresh()
            for tailer in [*tailers, *(managed.tailers.values() if managed else ())]:
                remaining_capacity = MAX_PENDING_EVENTS - len(pending)
                if remaining_capacity <= 0:
                    break
                try:
                    items = tailer.poll(remaining_capacity)
                except OSError as exc:
                    error = str(exc)
                    if tailer_errors.get(tailer.path) != error:
                        print(f'{tailer.path}: {error}', file=sys.stderr)
                        tailer_errors[tailer.path] = error
                    continue
                if tailer.path in tailer_errors:
                    print(f"{tailer.path}: log takibi yeniden başladı.", file=sys.stderr)
                    del tailer_errors[tailer.path]
                for item in items:
                    enqueue({**metadata, **item})

            if journal_tailer:
                try:
                    for item in journal_tailer.poll():
                        enqueue({**metadata, **item})
                except RuntimeError as exc:
                    print(f"Journald takibi durdu: {exc}", file=sys.stderr)
                    journal_tailer.close()
                    journal_tailer = None

            now = time.monotonic()
            if network_enabled and now >= next_network:
                events, previous_connections = collect_network_events(
                    metadata, previous_connections
                )
                for event in events:
                    enqueue(event)
                next_network = now + args.network_interval
            if now >= next_heartbeat:
                enqueue({
                    **metadata,
                    "event_type": "heartbeat",
                    "timestamp": utc_now(),
                })
                next_heartbeat = now + args.heartbeat_interval

            if pending and now >= next_flush:
                while len(pending) >= args.batch_size:
                    if not flush_batch():
                        break
                if pending and len(pending) < args.batch_size:
                    flush_batch()
                next_flush = time.monotonic() + 1
            if args.once:
                while pending:
                    if not flush_batch():
                        raise RuntimeError("Telemetry gönderimi başarısız; batch kuyrukta kaldı")
                return
            time.sleep(0.5)
    except KeyboardInterrupt:
        if pending:
            while pending:
                if not flush_batch():
                    break
    finally:
        for tailer in tailers:
            tailer.close()
        if managed:
            managed.close()
        if journal_tailer:
            journal_tailer.close()


def main(argv=None):
    parser = make_argument_parser()
    args = parser.parse_args(argv)
    run(args)


if __name__ == "__main__":
    main()
