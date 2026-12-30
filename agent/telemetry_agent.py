#!/usr/bin/env python3
"""Small cross-platform Sentinel telemetry collector."""

import argparse
import base64
import json
import os
import platform
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

API_PATH = "/api/telemetry/ingest"
FAILED_HTTP_CODES = range(500, 600)
MAX_PENDING_EVENTS = 2000
_NETWORK_ACCESS_WARNING_ACTIVE = False


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
    if log_type.lower() not in {"ssh", "apache", "linux", "hdfs", "windows", "android", "bgl"}:
        raise argparse.ArgumentTypeError(f"Desteklenmeyen log türü: {log_type}")
    return log_type.lower(), Path(path).expanduser()


class LogTailer:
    """Poll a file from EOF and reopen it safely after rotation or truncation."""

    def __init__(self, log_type, path, *, from_start=False):
        self.log_type = log_type
        self.path = Path(path)
        self.from_start = from_start
        self.handle = None
        self.identity = None
        self.offset = 0
        self.started = False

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
        self.offset = 0 if self.from_start or self.started else size
        self.handle.seek(self.offset)
        self.from_start = False
        self.started = True

    def poll(self):
        try:
            stat = self.path.stat()
            identity = (stat.st_dev, stat.st_ino)
            if self.handle is None or identity != self.identity or stat.st_size < self.offset:
                self._open(identity, stat.st_size)
        except FileNotFoundError:
            return []

        lines = []
        while True:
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
                lines.append({
                    "event_type": "log_line",
                    "log_type": self.log_type,
                    "line": line[:16384],
                    "timestamp": utc_now(),
                })
        return lines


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
    def __init__(self, endpoint, api_key, *, panel_password="", attempts=3, timeout=5):
        self.endpoint = endpoint.rstrip("/") + API_PATH
        self.api_key = api_key
        self.panel_password = panel_password
        self.attempts = attempts
        self.timeout = timeout

    def send(self, events):
        if not events:
            return
        body = json.dumps(events, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key,
        }
        if self.panel_password:
            credentials = base64.b64encode(f"agent:{self.panel_password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {credentials}"
        request = urllib.request.Request(
            self.endpoint, data=body, headers=headers, method="POST",
        )
        for attempt in range(self.attempts):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    response.read()
                return
            except urllib.error.HTTPError as exc:
                if exc.code not in FAILED_HTTP_CODES or attempt + 1 == self.attempts:
                    raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt + 1 == self.attempts:
                    raise
            time.sleep(2 ** attempt)


def make_argument_parser():
    parser = argparse.ArgumentParser(description="Sentinel SOC endpoint telemetry agent")
    parser.add_argument("--api-url", default="http://127.0.0.1:8080")
    parser.add_argument("--api-key", default=os.environ.get("SENTINEL_TELEMETRY_API_KEY", ""))
    parser.add_argument("--panel-password", default=os.environ.get("SENTINEL_PASSWORD", ""))
    parser.add_argument("--agent-id")
    parser.add_argument("--log-tail", action="store_true", help="Log dosyalarını yeni satırlar için izle")
    parser.add_argument("--log-file", action="append", type=parse_log_file_spec, default=[], metavar="TYPE=PATH")
    parser.add_argument("--from-start", action="store_true", help="Log dosyalarını baştan oku (varsayılan: EOF)")
    parser.add_argument("--network", action="store_true", help="Yeni/değişen TCP/UDP bağlantılarını izle")
    parser.add_argument("--network-interval", type=float, default=5.0)
    parser.add_argument("--heartbeat-interval", type=float, default=20.0)
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument("--simulate", action="store_true", help="Sentinel demo log ve ağ olayları üret")
    parser.add_argument("--once", action="store_true", help="Tek toplama döngüsünden sonra çık")
    return parser


def run(args):
    if not args.api_key:
        raise SystemExit("API anahtarı gerekli: --api-key veya SENTINEL_TELEMETRY_API_KEY")
    if not args.simulate and not (args.log_tail or args.network):
        raise SystemExit("En az bir mod seçin: --log-tail, --network veya --simulate")
    if args.log_tail and not args.log_file:
        raise SystemExit("--log-tail için en az bir --log-file TYPE=PATH gerekir")
    if args.batch_size < 1 or args.batch_size > 100:
        raise SystemExit("--batch-size 1-100 arasında olmalıdır")
    if args.network_interval <= 0 or args.heartbeat_interval <= 0:
        raise SystemExit("Aralıklar sıfırdan büyük olmalıdır")

    metadata = agent_identity(args.agent_id)
    client = IngestClient(args.api_url, args.api_key, panel_password=args.panel_password)
    if args.simulate:
        client.send(build_simulated_events(metadata))
        print("Simülasyon telemetrisi gönderildi.")
        return

    tailers = [
        LogTailer(log_type, path, from_start=args.from_start)
        for log_type, path in args.log_file
    ] if args.log_tail else []
    previous_connections = {}
    next_network = 0.0
    next_heartbeat = 0.0
    next_flush = 0.0
    pending = []

    def enqueue(event):
        if len(pending) >= MAX_PENDING_EVENTS:
            del pending[0]
            print("Gönderim kuyruğu doldu; en eski olay düşürüldü.", file=sys.stderr)
        pending.append(event)

    def flush_batch():
        batch = pending[:args.batch_size]
        try:
            client.send(batch)
        except urllib.error.HTTPError as exc:
            print(f"Telemetry batch reddedildi: HTTP {exc.code}", file=sys.stderr)
            if 400 <= exc.code < 500:
                del pending[:len(batch)]
                return True
            return False
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"Telemetry gönderimi ertelendi: {exc}", file=sys.stderr)
            return False
        del pending[:len(batch)]
        return True

    try:
        while True:
            if args.log_tail:
                for tailer in tailers:
                    try:
                        for item in tailer.poll():
                            enqueue({**metadata, **item})
                    except OSError as exc:
                        print(f'{tailer.path}: {exc}', file=sys.stderr)

            now = time.monotonic()
            if args.network and now >= next_network:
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


def main(argv=None):
    parser = make_argument_parser()
    args = parser.parse_args(argv)
    run(args)


if __name__ == "__main__":
    main()
