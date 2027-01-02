"""Alert notification preferences and trusted server-configured webhook delivery."""

import json
import logging
import os
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


logger = logging.getLogger(__name__)
SEVERITIES = frozenset({"critical", "high", "medium", "low"})
DEFAULT_PREFERENCES = {
    "severities": ["critical", "high"],
    "sources": [],
    "webhook_enabled": False,
}


class NotificationPreferences:
    def __init__(self, path):
        self._path = Path(path)
        self._lock = Lock()
        self._settings = self._load()

    def _load(self):
        if not self._path.is_file():
            return dict(DEFAULT_PREFERENCES)
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            logger.warning("Bildirim ayarları okunamadı; varsayılanlar kullanılıyor")
            return dict(DEFAULT_PREFERENCES)
        if not isinstance(data, dict):
            return dict(DEFAULT_PREFERENCES)
        try:
            return self._validate(data)
        except ValueError:
            logger.warning("Bildirim ayarları geçersiz; varsayılanlar kullanılıyor")
            return dict(DEFAULT_PREFERENCES)

    @staticmethod
    def _validate(data):
        severities = data.get("severities", DEFAULT_PREFERENCES["severities"])
        sources = data.get("sources", DEFAULT_PREFERENCES["sources"])
        webhook_enabled = data.get("webhook_enabled", False)
        if not isinstance(severities, list) or any(
            not isinstance(value, str) or value not in SEVERITIES for value in severities
        ):
            raise ValueError("Önem filtreleri geçersiz")
        if not isinstance(sources, list) or len(sources) > 100 or any(
            not isinstance(value, str) or not value.strip() or len(value) > 100
            for value in sources
        ):
            raise ValueError("Kaynak filtreleri geçersiz")
        if not isinstance(webhook_enabled, bool):
            raise ValueError("Webhook etkinliği boolean olmalıdır")
        return {
            "severities": list(dict.fromkeys(severities)),
            "sources": list(dict.fromkeys(value.strip() for value in sources)),
            "webhook_enabled": webhook_enabled,
        }

    def get(self):
        with self._lock:
            return {
                **self._settings,
                "severities": list(self._settings["severities"]),
                "sources": list(self._settings["sources"]),
            }

    def update(self, data):
        settings = self._validate(data)
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_name(f"{self._path.name}.tmp")
            temporary.write_text(
                json.dumps(settings, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            os.replace(temporary, self._path)
            self._settings = settings
            return {
                **settings,
                "severities": list(settings["severities"]),
                "sources": list(settings["sources"]),
            }


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class AlertWebhook:
    def __init__(self, url, preferences):
        self._url = str(url or "").strip()
        self._preferences = preferences
        if self._url:
            parsed = urlsplit(self._url)
            if (
                len(self._url) > 2048
                or parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.fragment
            ):
                raise ValueError("Webhook URL must be a credential-free HTTPS URL")
        self._opener = build_opener(_NoRedirectHandler())

    @property
    def configured(self):
        return bool(self._url)

    def deliver(self, alerts):
        if not self._url:
            return
        settings = self._preferences.get()
        if not settings["webhook_enabled"]:
            return
        selected = [
            {
                "type": alert["type"],
                "severity": alert["severity"],
                "source": alert.get("source", "Endpoint Telemetry"),
                "hostname": alert["hostname"],
                "ip": alert.get("ip"),
                "timestamp": alert["timestamp"],
            }
            for alert in alerts
            if alert.get("severity") in settings["severities"]
            and (not settings["sources"] or alert.get("source") in settings["sources"])
        ]
        if not selected:
            return

        payload = json.dumps({"alerts": selected}, ensure_ascii=False).encode("utf-8")
        request = Request(
            self._url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=3) as response:
                response.read(1024)
                if not 200 <= response.status < 300:
                    logger.warning("Alert webhook returned HTTP %s", response.status)
        except (HTTPError, URLError, OSError, TimeoutError) as error:
            logger.warning("Alert webhook delivery failed (%s)", type(error).__name__)
