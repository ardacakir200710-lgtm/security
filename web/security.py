"""Authentication, CSRF checks, and browser security headers for the panel."""

from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse

import config
from .auth import SESSION_COOKIE_NAME

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Telemetry ingest has its own X-API-Key authentication in the route handler.
PUBLIC_PATHS = {"/login", "/api/auth/login", "/api/telemetry/ingest"}


def _is_cross_origin(request):
    """Reject browser writes initiated by another origin."""
    origin = request.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc != request.headers.get("host")


def _secure_headers(response):
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Content-Security-Policy", (
        "default-src 'self'; base-uri 'self'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
    ))
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if config.PANEL_COOKIE_SECURE:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


async def protect_panel(request: Request, call_next):
    if request.method not in SAFE_METHODS and _is_cross_origin(request):
        return _secure_headers(JSONResponse(
            {"detail": "Farklı kaynaktan gelen istek reddedildi"},
            status_code=403,
        ))

    path = request.url.path
    is_public = path in PUBLIC_PATHS or path == "/static" or path.startswith("/static/")
    if not is_public:
        auth_store = getattr(request.app.state, "auth_store", None)
        if auth_store is None or not auth_store.verify_session(
            request.cookies.get(SESSION_COOKIE_NAME),
        ):
            if path.startswith("/api/"):
                return _secure_headers(JSONResponse(
                    {"detail": "Oturum açmanız gerekiyor"},
                    status_code=401,
                ))
            return _secure_headers(RedirectResponse("/login", status_code=303))

    return _secure_headers(await call_next(request))
