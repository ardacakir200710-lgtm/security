"""Panelden eklenen canlı log kaynaklarını doğrular ve saklar."""

import os
import stat
from pathlib import Path

from config import (
    AUTH_DB_FILE, AUTH_SECRET_FILE, DATA_DIR, TELEMETRY_API_KEY_FILE, TELEMETRY_DB_FILE,
)
from parser import parse_line
from parser.parser import PARSERS

from .ops import JsonStore

MAX_SOURCES = 50
MAX_TITLE_LENGTH = 60
MAX_PATH_LENGTH = 1024
# Biçim denetimi için dosyanın sonundan okunan bayt sayısı.
SAMPLE_BYTES = 64 * 1024


class SourceError(ValueError):
    """Kullanıcıya gösterilecek doğrulama hatası."""


def _is_protected(path):
    """Oturum, API anahtarı ve veritabanı dosyaları log diye okutulamaz."""
    secrets = (AUTH_DB_FILE, AUTH_SECRET_FILE, TELEMETRY_API_KEY_FILE, TELEMETRY_DB_FILE)
    return path.is_relative_to(DATA_DIR.resolve()) or path in {Path(item).resolve() for item in secrets}


def _check_format(path, log_type):
    """Dosyada satır varsa en az birinin seçilen türe uyması beklenir."""
    with path.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        handle.seek(max(0, size - SAMPLE_BYTES))
        lines = handle.read(SAMPLE_BYTES).decode("utf-8", errors="replace").splitlines()
    if size > SAMPLE_BYTES:
        lines = lines[1:]  # İlk satır ortasından kesilmiş olabilir.
    lines = [line for line in lines if line.strip()]
    if lines and not any(parse_line(log_type, line) for line in lines):
        raise SourceError("Dosyadaki satırlar seçilen log türüne uymuyor; başka bir tür deneyin")


def _validate_path(value, log_type):
    if not value or len(value) > MAX_PATH_LENGTH or not value.isprintable():
        raise SourceError("Geçerli bir dosya yolu girin")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise SourceError("Dosya yolu tam olmalıdır (ör. /var/log/nginx/access.log)")
    try:
        # Sembolik bağlantılar çözülür; korunan dosyalara dolaylı yoldan ulaşılamaz.
        path = path.resolve(strict=True)
        if _is_protected(path):
            raise SourceError("Sentinel'in kendi veri dosyaları log kaynağı olamaz")
        # FIFO veya aygıt dosyasını açmak sunucuyu kilitleyebilir; önce tür denetlenir.
        if not stat.S_ISREG(path.stat().st_mode):
            raise SourceError("Yol normal bir dosyayı göstermelidir")
        _check_format(path, log_type)
    except FileNotFoundError as exc:
        raise SourceError("Dosya bulunamadı") from exc
    except PermissionError as exc:
        raise SourceError("Sentinel'in bu dosyayı okuma izni yok") from exc
    except (OSError, RuntimeError) as exc:
        raise SourceError("Dosya okunamadı") from exc
    return path


class LogSourceStore(JsonStore):
    def __init__(self, path, builtin):
        # builtin: {ad: (log türü, yol)}; yapılandırmadan gelen ve silinemeyen kaynaklar.
        super().__init__(path)
        self._builtin = builtin

    def list(self):
        with self.lock:
            return [dict(item) for item in self.items]

    def create(self, title, log_type, path):
        title, log_type = " ".join(title.split()), log_type.strip().lower()
        if not title or len(title) > MAX_TITLE_LENGTH or not title.isprintable():
            raise SourceError(f"Kaynak adı 1-{MAX_TITLE_LENGTH} karakter olmalıdır")
        if log_type not in PARSERS:
            raise SourceError("Desteklenmeyen log türü")
        resolved = _validate_path(path.strip(), log_type)
        item = {"title": title, "log_type": log_type, "path": str(resolved)}
        with self.lock:
            if len(self.items) >= MAX_SOURCES:
                raise SourceError(f"En fazla {MAX_SOURCES} kaynak eklenebilir")
            titles = {name.casefold() for name in self._builtin}
            titles.update(source["title"].casefold() for source in self.items)
            if title.casefold() in titles:
                raise SourceError("Bu adda bir kaynak zaten var")
            paths = {str(Path(file).resolve()) for _, file in self._builtin.values() if file}
            paths.update(source["path"] for source in self.items)
            if str(resolved) in paths:
                raise SourceError("Bu dosya zaten izleniyor")
        return self.add(item)

    def remove(self, source_id):
        with self.lock:
            item = next((source for source in self.items if source["id"] == source_id), None)
            if item is not None:
                self.items.remove(item)
                self._save()
            return item
