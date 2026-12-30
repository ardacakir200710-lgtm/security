"""Ban listesinin JSON dosyasında kalıcı olarak saklanması."""

import json
import logging
import os
import shutil
import time
from datetime import datetime
from pathlib import Path
from threading import Lock

from ip_utils import normalize_ip

logger = logging.getLogger(__name__)

REPLACE_ATTEMPTS = 5


def _is_valid_entry(ip, item):
    # Elle düzenlenmiş ya da bozulmuş kayıtlar listeleme sırasında hata vermesin diye denetlenir.
    return (
        normalize_ip(ip) == ip
        and isinstance(item, dict)
        and item.get("ip") == ip
        and isinstance(item.get("reason"), str)
        and isinstance(item.get("banned_at"), str)
    )


class BanStore:
    """Yalnızca kayıt tutar; ağ trafiğini engellemez."""

    def __init__(self, path):
        self._path = Path(path)
        # Aynı anda gelen iki ban isteğinin birbirinin kaydını ezmesini önler.
        self._lock = Lock()
        self._items = self._load()

    def _load(self):
        if not self._path.is_file():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except ValueError:  # Geçersiz JSON veya UTF-8
            data = None
        if not isinstance(data, dict):
            self._backup_damaged_file()
            return {}
        items = {ip: item for ip, item in data.items() if _is_valid_entry(ip, item)}
        # Geçersiz kayıtlar listeye alınmaz ama kopyası saklandığı için kaybolmaz.
        if len(items) != len(data):
            self._backup_damaged_file()
        return items

    def _backup_damaged_file(self):
        """Sonraki kayıt eski veriyi ezmeden önce dosyanın kopyasını saklar."""
        backup = self._path.with_name(f"{self._path.name}.bozuk-{datetime.now():%Y%m%d-%H%M%S}")
        shutil.copy2(self._path, backup)
        logger.warning("Ban dosyasında geçersiz veri var, kopyası saklandı: %s", backup)

    def _save(self, items):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # Önce geçici dosyaya yazılır, sonra asıl dosyanın yerine geçirilir. Yazma yarıda
        # kesilse bile eski ban listesi bozulmaz.
        temporary_path = self._path.with_name(f"{self._path.name}.tmp")
        temporary_path.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
        for attempt in range(1, REPLACE_ATTEMPTS + 1):
            try:
                os.replace(temporary_path, self._path)
                break
            except PermissionError:  # Windows'ta OneDrive/antivirüs dosyayı kısa süre kilitleyebilir.
                if attempt == REPLACE_ATTEMPTS:
                    raise
                time.sleep(0.05 * attempt)
        # Bellekteki liste ancak diske yazma başarılı olunca güncellenir.
        self._items = items

    def list(self):
        return sorted(self._items.values(), key=lambda item: item["banned_at"], reverse=True)

    def add(self, ip, reason):
        item = {
            "ip": ip,
            "reason": reason,
            "banned_at": datetime.now().astimezone().isoformat(),
            "status": "active",
        }
        with self._lock:
            # {**eski, yeni} mevcut sözlüğü değiştirmeden yeni bir kopya oluşturur.
            self._save({**self._items, ip: item})
        return item

    def remove(self, ip):
        with self._lock:
            if ip not in self._items:
                return False
            self._save({key: item for key, item in self._items.items() if key != ip})
        return True
