"""Panel için kaynak (CSRF) kontrolü ve isteğe bağlı parola koruması."""

import base64
import binascii
import secrets
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

import config

# Yalnızca veri okuyan istekler; bunlar bir şeyi değiştirmediği için CSRF riski taşımaz.
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _has_valid_password(request):
    # HTTP Basic başlığı "Basic <base64(kullanıcı:parola)>" biçimindedir.
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        credentials = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return False
    password = credentials.partition(b":")[2]
    # compare_digest hep aynı sürede çalışır; yanıt süresinden parola tahmin edilemez.
    return secrets.compare_digest(password, config.PANEL_PASSWORD.encode("utf-8"))


def _is_cross_origin(request):
    """Tarayıcılar başka siteden gelen yazma isteklerine her zaman Origin ekler."""
    origin = request.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc != request.headers.get("host")


# CSRF: kötü niyetli bir sitenin, açık tarayıcınız üzerinden panele istek göndermesi.
async def protect_panel(request: Request, call_next):
    if config.PANEL_PASSWORD and not _has_valid_password(request):
        return JSONResponse(
            {"detail": "Parola gerekli"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="Sentinel SOC", charset="UTF-8"'},
        )
    if request.method not in SAFE_METHODS and _is_cross_origin(request):
        return JSONResponse({"detail": "Farklı kaynaktan gelen istek reddedildi"}, status_code=403)
    # Denetimlerden geçen istek asıl adres fonksiyonuna iletilir.
    return await call_next(request)
