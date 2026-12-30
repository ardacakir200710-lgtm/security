"""Incident kayıtlarını JSON dosyasında saklar."""

import json
import os
import shutil
from datetime import datetime
from pathlib import Path
from threading import Lock
from uuid import uuid4


INCIDENT_STATUSES = {"open", "investigating", "resolved", "closed"}


class IncidentStore:
    def __init__(self, path):
        self._path = Path(path)
        self._lock = Lock()
        self._items = self._load()

    def _load(self):
        if not self._path.is_file():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            str(key): item for key, item in data.items()
            if isinstance(item, dict) and item.get("id") == key
        }

    def _save(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._path.with_name(f"{self._path.name}.tmp")
        temporary.write_text(json.dumps(self._items, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, self._path)

    def list(self):
        return sorted(self._items.values(), key=lambda item: item.get("updated_at", ""), reverse=True)

    def get(self, incident_id):
        return self._items.get(incident_id)

    def create(self, data):
        now = datetime.now().astimezone().isoformat()
        incident_id = str(uuid4())
        item = {
            "id": incident_id,
            "title": str(data.get("title") or "Güvenlik incidenti")[:200],
            "description": str(data.get("description") or "")[:5000],
            "status": "open",
            "assignee": str(data.get("assignee") or "")[:100],
            "severity": str(data.get("severity") or "medium").lower(),
            "risk_score": max(0, min(100, int(data.get("risk_score") or 0))),
            "address": str(data.get("address") or "")[:100],
            "mitre": data.get("mitre") if isinstance(data.get("mitre"), list) else [],
            "notes": [],
            "created_at": now,
            "updated_at": now,
        }
        with self._lock:
            self._items[incident_id] = item
            self._save()
        return item

    def update(self, incident_id, data):
        with self._lock:
            item = self._items.get(incident_id)
            if item is None:
                return None
            if data.get("status") in INCIDENT_STATUSES:
                item["status"] = data["status"]
            if "assignee" in data:
                item["assignee"] = str(data["assignee"])[:100]
            if "description" in data:
                item["description"] = str(data["description"])[:5000]
            if "note" in data:
                note = str(data["note"]).strip()[:2000]
                if note:
                    item["notes"].append({
                        "text": note,
                        "created_at": datetime.now().astimezone().isoformat(),
                    })
            item["updated_at"] = datetime.now().astimezone().isoformat()
            self._save()
            return dict(item)
