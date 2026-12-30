"""Denetim, human feedback ve model operasyon kayıtları."""

import json
import os
from datetime import datetime
from pathlib import Path
from threading import Lock
from uuid import uuid4


class JsonStore:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = Lock()
        self.items = self._load()

    def _load(self):
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f"{self.path.name}.tmp")
        temporary.write_text(json.dumps(self.items, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)

    def add(self, item):
        item = dict(item)
        item.setdefault("id", str(uuid4()))
        item.setdefault("created_at", datetime.now().astimezone().isoformat())
        with self.lock:
            self.items.append(item)
            self._save()
        return item


class AuditStore(JsonStore):
    def record(self, actor, action, target, details=None):
        return self.add({
            "actor": actor or "panel",
            "action": action,
            "target": target,
            "details": details or {},
        })


class FeedbackStore(JsonStore):
    def record(self, label, log_type, event, message, address=None, source=None):
        label = "expected" if label == "expected" else "unexpected"
        return self.add({
            "label": label,
            "log_type": str(log_type),
            "event": str(event or ""),
            "message": str(message or "")[:5000],
            "address": str(address or "")[:100],
            "source": str(source or "")[:100],
        })


class ModelRegistry(JsonStore):
    def register(self, version, metrics, experiment=None, notes=None):
        return self.add({
            "version": version,
            "metrics": metrics,
            "experiment": experiment or {},
            "notes": notes or "",
            "status": "candidate",
        })
