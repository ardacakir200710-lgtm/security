"""Veritabanında biriken canlı log satırlarını ML analizi için okur."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from config import SIMULATED_LOG_FILES
from parser import parse_line

# Log türü -> kaynağını bildirmeyen ajanlar için panelde gösterilen ad ("ssh" -> "OpenSSH").
SOURCE_TITLES = {log_type: title for title, (log_type, _) in SIMULATED_LOG_FILES.items()}
# ML her kaynağın en yeni kayıtlarına bakar; eski düzen yeni "normal"i gölgelemez.
MAX_ROWS_PER_SOURCE = 5000
MAX_SCANNED_ROWS = 100_000
PAGE_ROWS = 5000


def default_source(log_type):
    return SOURCE_TITLES.get(log_type, log_type)


def load_live_logs(db_path, titles=None):
    """{kaynak: [ayrıştırılmış kayıt]} döndürür; kayıtlar eskiden yeniye sıralıdır."""
    sources = {title: [] for title in titles or ()}
    if not Path(db_path).is_file():
        return sources
    with closing(sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)) as database:
        database.execute("PRAGMA busy_timeout = 5000")
        before, scanned = None, 0
        while scanned < MAX_SCANNED_ROWS:
            # Sayfa sayfa okunur ki sunucunun yazmaları uzun süre beklemesin.
            rows = database.execute(
                "SELECT id, event_json FROM telemetry_events WHERE ? IS NULL OR id < ? "
                "ORDER BY id DESC LIMIT ?", (before, before, PAGE_ROWS),
            ).fetchall()
            if not rows:
                break
            before, scanned = rows[-1][0], scanned + len(rows)
            for _, event_json in rows:
                event = json.loads(event_json)
                if event["event_type"] != "log_line":
                    continue
                title = event.get("source") or default_source(event["log_type"])
                if titles is not None and title not in sources:
                    continue
                logs = sources.setdefault(title, [])
                if len(logs) >= MAX_ROWS_PER_SOURCE:
                    continue
                log = parse_line(event["log_type"], event["line"])
                if log:
                    # Olayın UTC'ye çevrilmiş zamanı, panelin kullandığı yerel saate döndürülür.
                    log["timestamp"] = datetime.fromisoformat(event["timestamp"]).astimezone().replace(tzinfo=None)
                    logs.append(log)
    for logs in sources.values():
        logs.reverse()
    return sources
