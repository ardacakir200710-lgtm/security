"""Incident kayıtlarını JSON dosyasında saklar."""

import json
import os
import shutil
from datetime import datetime
from pathlib import Path
from threading import Lock
from uuid import uuid4


INCIDENT_STATUSES = {"open", "investigating", "resolved", "closed"}
MAX_INCIDENT_HISTORY = 500
MAX_INCIDENT_EVIDENCE = 100
MAX_INCIDENT_NOTES = 200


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
            str(key): {
                **item,
                "notes": item.get("notes") if isinstance(item.get("notes"), list) else [],
                "evidence": item.get("evidence") if isinstance(item.get("evidence"), list) else [],
                "history": item.get("history") if isinstance(item.get("history"), list) else [],
            }
            for key, item in data.items()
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

    @staticmethod
    def _record_history(item, action, actor, details=None):
        item["history"].append({
            "action": action,
            "actor": str(actor or "panel")[:100],
            "details": details or {},
            "created_at": datetime.now().astimezone().isoformat(),
        })
        del item["history"][:-MAX_INCIDENT_HISTORY]

    def create(self, data, actor="panel"):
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
            "evidence": [],
            "history": [],
            "created_at": now,
            "updated_at": now,
        }
        self._record_history(item, "created", actor, {"title": item["title"]})
        with self._lock:
            self._items[incident_id] = item
            self._save()
        return item

    def update(self, incident_id, data, actor="panel"):
        with self._lock:
            item = self._items.get(incident_id)
            if item is None:
                return None

            if (
                str(data.get("note") or "").strip()
                and len(item["notes"]) >= MAX_INCIDENT_NOTES
            ):
                raise ValueError("Incident notları için saklama sınırına ulaşıldı")
            if (
                str(data.get("evidence") or "").strip()
                and len(item["evidence"]) >= MAX_INCIDENT_EVIDENCE
            ):
                raise ValueError("Incident kanıtları için saklama sınırına ulaşıldı")

            changes = {}
            if data.get("status") in INCIDENT_STATUSES and data["status"] != item.get("status"):
                changes["status"] = {"from": item.get("status"), "to": data["status"]}
                item["status"] = data["status"]
            if "assignee" in data:
                assignee = str(data["assignee"] or "").strip()[:100]
                if assignee != item.get("assignee", ""):
                    changes["assignee"] = {"from": item.get("assignee", ""), "to": assignee}
                    item["assignee"] = assignee
            if "description" in data:
                description = str(data["description"] or "")[:5000]
                if description != item.get("description", ""):
                    changes["description"] = {"changed": True}
                    item["description"] = description
            if "note" in data:
                note = str(data["note"]).strip()[:2000]
                if note:
                    note_item = {
                        "text": note,
                        "actor": str(actor or "panel")[:100],
                        "created_at": datetime.now().astimezone().isoformat(),
                    }
                    item["notes"].append(note_item)
                    changes["note"] = {"added": True}
            if "evidence" in data:
                evidence = str(data["evidence"] or "").strip()[:2000]
                if evidence:
                    evidence_item = {
                        "text": evidence,
                        "actor": str(actor or "panel")[:100],
                        "created_at": datetime.now().astimezone().isoformat(),
                    }
                    item["evidence"].append(evidence_item)
                    changes["evidence"] = {"added": True}

            if changes:
                now = datetime.now().astimezone().isoformat()
                item["updated_at"] = now
                self._record_history(item, "updated", actor, changes)
                self._save()
            return dict(item)
