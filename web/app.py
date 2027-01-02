import atexit
import asyncio
import hmac
import json
from datetime import datetime, timedelta, timezone

from fastapi import BackgroundTasks, Body, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from config import (
    ALLOWED_HOSTS, AUDIT_FILE, AUTH_DB_FILE, AUTH_SECRET_FILE, BANS_FILE,
    ALERT_WEBHOOK_URL, FEEDBACK_FILE, INCIDENTS_FILE, NOTIFICATIONS_FILE,
    JOURNALCTL_ENABLED, LIVE_LOG_FILES, LOG_MODE, LOG_SOURCES_FILE, MODEL_FILE,
    MODEL_REGISTRY_FILE, STATIC_DIR, TELEMETRY_API_KEY, TELEMETRY_DB_FILE,
    PANEL_COOKIE_SECURE,
)
from ip_utils import is_bannable_ip, normalize_ip

from .auth import AuthStore, SESSION_COOKIE_NAME, SESSION_TTL_SECONDS
from .bans import BanStore
from .events import EventBroker
from .live_logs import SOURCE_TITLES, default_source
from .incidents import INCIDENT_STATUSES, IncidentStore
from .notifications import AlertWebhook, NotificationPreferences
from .ops import AuditStore, FeedbackStore, ModelRegistry
from .security import protect_panel
from .sources import LogSourceStore, SourceError
from .telemetry import MAX_BODY_SIZE, TelemetryError, TelemetryStore
from .worker import WorkerAnalysisRunner, data_quality, train_feedback

# Web sunucusu ve API adresleri. Asıl iş analysis, bans, events ve security modüllerindedir.
app = FastAPI(title="Sentinel Security Operations")
# Ara katmanlar (middleware) her istekte, adres fonksiyonundan önce çalışır:
# önce Host, oturum ve istek kaynağı denetlenir.
app.middleware("http")(protect_panel)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Bu üç nesne sunucu açılırken bir kez oluşturulur ve tüm istekler tarafından paylaşılır.
broker = EventBroker()
ban_store = BanStore(BANS_FILE)
incident_store = IncidentStore(INCIDENTS_FILE)
audit_store = AuditStore(AUDIT_FILE)
notification_preferences = NotificationPreferences(NOTIFICATIONS_FILE)
alert_webhook = AlertWebhook(ALERT_WEBHOOK_URL, notification_preferences)
feedback_store = FeedbackStore(FEEDBACK_FILE)
model_registry = ModelRegistry(MODEL_REGISTRY_FILE)
telemetry_store = TelemetryStore(TELEMETRY_DB_FILE)
# Yapılandırmadan gelen kaynaklar: {ad: (log türü, dosya yolu)}; journald'ın dosyası yoktur.
builtin_sources = dict(LIVE_LOG_FILES)
if JOURNALCTL_ENABLED:
    builtin_sources[default_source("journal")] = ("journal", None)
source_store = LogSourceStore(LOG_SOURCES_FILE, builtin_sources)
atexit.register(telemetry_store.close)
auth_store = AuthStore(AUTH_DB_FILE, AUTH_SECRET_FILE)
app.state.auth_store = auth_store
atexit.register(auth_store.close)
# asyncio görevleri yalnızca zayıf referansla tutar; bitene kadar burada saklanırlar.
background_tasks = set()
# Yapılandırmada olmayan bir kaynak (ör. uzak ajan) son kaydından sonra bu süre listede kalır.
EXTERNAL_SOURCE_AGE = timedelta(hours=24)


def list_sources():
    """İzlenen kaynakları, okunan kayıt sayılarıyla birlikte döndürür."""
    stats = telemetry_store.source_stats()
    items = [
        {"id": None, "title": title, "log_type": log_type, "path": str(path) if path else None,
         "custom": False, "simulated": LOG_MODE == "simulated"}
        for title, (log_type, path) in builtin_sources.items()
    ]
    items += [
        {"id": source["id"], "title": source["title"], "log_type": source["log_type"],
         "path": source["path"], "custom": True, "simulated": False}
        for source in source_store.list()
    ]
    known = {item["title"] for item in items}
    oldest = (datetime.now(timezone.utc) - EXTERNAL_SOURCE_AGE).isoformat(timespec="seconds")
    items += [
        {"id": None, "title": title, "log_type": log_type, "path": None,
         "custom": False, "simulated": False}
        for log_type, title in SOURCE_TITLES.items()
        if title not in known and (stats.get(title, {}).get("last_seen") or "") >= oldest
    ]
    empty = {"event_count": 0, "unmatched_count": 0, "last_seen": None}
    return [{**item, **stats.get(item["title"], empty)} for item in items]


def source_titles():
    return [item["title"] for item in list_sources()]


runner = WorkerAnalysisRunner(
    TELEMETRY_DB_FILE, broker, MODEL_FILE,
    feedback=lambda: list(feedback_store.items),
    titles=source_titles,
    findings=lambda: telemetry_store.findings()["items"],
)


class LogSourceInput(BaseModel):
    title: str
    log_type: str
    path: str


class NotificationSettingsInput(BaseModel):
    severities: list[str] = Field(max_length=4)
    sources: list[str] = Field(max_length=100)
    webhook_enabled: bool


class IncidentUpdateInput(BaseModel):
    status: str | None = Field(default=None, max_length=20)
    assignee: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=5000)
    note: str | None = Field(default=None, max_length=2000)
    evidence: str | None = Field(default=None, max_length=2000)


@app.get("/login")
def login_page():
    return FileResponse(STATIC_DIR / "login.html", media_type="text/html")


@app.post("/api/auth/login")
async def login(request: Request):
    content_length = request.headers.get("content-length")
    if content_length:
        if not content_length.isdecimal():
            raise HTTPException(400, "Invalid Content-Length")
        if int(content_length) > 4096:
            raise HTTPException(413, "Login payload exceeds 4 KiB")
    raw_body = bytearray()
    async for chunk in request.stream():
        if len(raw_body) + len(chunk) > 4096:
            raise HTTPException(413, "Login payload exceeds 4 KiB")
        raw_body.extend(chunk)
    try:
        credentials = json.loads(raw_body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(400, "Payload must be valid JSON") from exc
    if not isinstance(credentials, dict):
        raise HTTPException(422, "Login payload must be an object")

    username = credentials.get("username")
    password = credentials.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(422, "Username and password must be strings")
    address = request.client.host if request.client else "unknown"
    store = request.app.state.auth_store
    token, rate_limited = await asyncio.to_thread(store.authenticate, username, password, address)
    if token is None:
        if rate_limited:
            raise HTTPException(429, "Too many login attempts; try again later")
        raise HTTPException(401, "Username or password is incorrect")

    response = JSONResponse({"authenticated": True})
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=PANEL_COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return response


@app.post("/api/auth/logout")
def logout(request: Request):
    request.app.state.auth_store.logout(request.cookies.get(SESSION_COOKIE_NAME))
    response = JSONResponse({"authenticated": False})
    response.delete_cookie(
        SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=PANEL_COOKIE_SECURE,
        samesite="strict",
    )
    return response


# Adresteki IP'yi doğrular; geçersizse HTTPException isteği 400 hatasıyla bitirir.
def require_ip(value):
    ip = normalize_ip(value)
    if ip is None:
        raise HTTPException(400, "Geçersiz IP adresi")
    return ip


# Panel açılınca ya da bağlantı yenilenince son sonuçları buradan alır.
@app.get("/api/status")
async def status():
    return runner.status()


@app.get("/api/sources")
def sources():
    items = list_sources()
    return {"count": len(items), "log_mode": LOG_MODE, "items": items}


@app.post("/api/sources", status_code=201)
def create_source(source: LogSourceInput):
    try:
        item = source_store.create(source.title, source.log_type, source.path)
    except SourceError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit_store.record("panel", "source_create", item["title"], {
        "log_type": item["log_type"], "path": item["path"],
    })
    return {"accepted": True, "item": item}


@app.delete("/api/sources/{source_id}")
def delete_source(source_id: str):
    item = source_store.remove(source_id)
    if item is None:
        raise HTTPException(404, "Kaynak bulunamadı")
    telemetry_store.forget_source(item["title"])
    audit_store.record("panel", "source_delete", item["title"], {"path": item["path"]})
    return {"accepted": True, "item": item}


@app.post("/api/analyze", status_code=202)
async def analyze(retrain: bool = False):
    """Analizi arka planda başlatır; retrain=true kayıtlı modeli kullanmadan yeniden eğitir."""
    if not runner.try_start():
        raise HTTPException(409, "Analiz zaten çalışıyor")
    # Analiz uzun sürdüğü için ayrı iş parçacığında çalışır; istemciye hemen yanıt verilir.
    task = asyncio.create_task(asyncio.to_thread(runner.run, retrain))
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return {"accepted": True}


@app.post("/api/telemetry/ingest", status_code=202)
async def ingest_telemetry(
    request: Request,
    background_tasks: BackgroundTasks,
    x_api_key: str = Header(default="", alias="X-API-Key"),
):
    if not TELEMETRY_API_KEY:
        raise HTTPException(503, "Telemetry ingest is disabled: configure a local API key")
    if not hmac.compare_digest(
        x_api_key.encode("utf-8"), TELEMETRY_API_KEY.encode("utf-8")
    ):
        raise HTTPException(401, "Invalid telemetry API key")
    content_length = request.headers.get("content-length")
    if content_length:
        if not content_length.isdecimal():
            raise HTTPException(400, "Invalid Content-Length")
        if int(content_length) > MAX_BODY_SIZE:
            raise HTTPException(413, "Payload 1 MiB sınırını aşıyor")
    raw_body = bytearray()
    async for chunk in request.stream():
        if len(raw_body) + len(chunk) > MAX_BODY_SIZE:
            raise HTTPException(413, "Payload 1 MiB sınırını aşıyor")
        raw_body.extend(chunk)
    try:
        payload = json.loads(raw_body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(400, "Payload geçerli JSON değil") from exc
    previous_version = telemetry_store.findings_version
    try:
        result = telemetry_store.ingest_batch(payload, include_new_alerts=True)
    except TelemetryError as exc:
        raise HTTPException(exc.status_code, str(exc)) from exc
    new_alerts = result.pop("new_alerts", [])
    # Şüpheli Davranışlar tablosu bu olayla yenilenir; normal satırlar olay üretmez.
    if telemetry_store.findings_version != previous_version or new_alerts:
        broker.publish("telemetry_findings", new_alerts=new_alerts)
    if new_alerts:
        background_tasks.add_task(alert_webhook.deliver, new_alerts)
    return result


@app.get("/api/telemetry/findings")
def telemetry_findings():
    return telemetry_store.findings()


@app.get("/api/telemetry/summary")
def telemetry_summary():
    return telemetry_store.summary()


@app.get("/api/telemetry/events")
def telemetry_events(
    agent_id: str = Query(None, max_length=128),
    event_type: str = Query(None, max_length=20),
    protocol: str = Query(None, max_length=8),
    severity: str = Query(None, max_length=16),
    search: str = Query(None, max_length=200),
    limit: int = Query(200, ge=1, le=500),
):
    if event_type and event_type not in {"network", "log_line"}:
        raise HTTPException(422, "Geçersiz telemetri olay türü")
    if protocol and protocol.upper() not in {"TCP", "UDP"}:
        raise HTTPException(422, "protocol TCP veya UDP olmalıdır")
    if severity and severity.lower() not in {"low", "medium", "high", "critical"}:
        raise HTTPException(422, "Geçersiz severity filtresi")
    return telemetry_store.events(
        agent_id=agent_id,
        event_type=event_type,
        protocol=protocol,
        severity=severity,
        search=search,
        limit=limit,
    )


@app.get("/api/telemetry/agents")
def telemetry_agents():
    return telemetry_store.agents()


# Ban işlemleri diske yazar; "def" olduklarında FastAPI onları olay döngüsü dışında çalıştırır.
@app.get("/api/bans")
def bans():
    items = ban_store.list()
    return {"count": len(items), "items": items}


@app.post("/api/bans/{ip}")
def ban_ip(ip: str, reason: str = Query("Web panelinden manuel ban", max_length=200)):
    normalized_ip = require_ip(ip)
    if not is_bannable_ip(normalized_ip):
        raise HTTPException(400, "Bu adres banlanamaz")
    item = ban_store.add(normalized_ip, reason)
    audit_store.record("panel", "ban", normalized_ip, {"reason": reason})
    return {"accepted": True, "item": item}


@app.delete("/api/bans/{ip}")
def unban_ip(ip: str):
    normalized_ip = require_ip(ip)
    if not ban_store.remove(normalized_ip):
        raise HTTPException(404, "Ban bulunamadı")
    audit_store.record("panel", "unban", normalized_ip)
    return {"accepted": True, "ip": normalized_ip}


@app.get("/api/audit")
def audit(limit: int = Query(200, ge=1, le=1000)):
    return {"count": len(audit_store.items), "items": list(reversed(audit_store.items[-limit:]))}


@app.post("/api/feedback")
def feedback(
    label: str = Query(...),
    log_type: str = Query(..., max_length=50),
    event: str = Query("", max_length=100),
    message: str = Query("", max_length=5000),
    address: str = Query("", max_length=100),
    source: str = Query("", max_length=100),
):
    if label not in {"expected", "unexpected"}:
        raise HTTPException(400, "Etiket expected veya unexpected olmalıdır")
    item = feedback_store.record(label, log_type, event, message, address, source)
    audit_store.record("panel", "feedback", item["id"], {"label": label, "event": event})
    return {"accepted": True, "item": item}


@app.get("/api/model/registry")
def model_registry_status():
    items = list(reversed(model_registry.items))
    active_model = {
        "id": "active-model-v8",
        "version": "isolationforest-v8",
        "metrics": {
            "precision": None,
            "recall": None,
            "false_positive_rate": None,
        },
        "experiment": {"name": "active"},
        "notes": "Aktif model; human-feedback kayıtları geldikçe Precision/Recall ölçülür.",
        "status": "active",
        "created_at": "Aktif",
    }
    if not any(item.get("status") == "active" for item in items):
        items.insert(0, active_model)
    return {"count": len(items), "items": items}


@app.get("/api/model/compare")
def compare_models():
    # Yeterli geri bildirim olmadığı için ölçülemeyen kayıtlar karşılaştırılamaz.
    items = [item for item in model_registry.items if item["metrics"].get("precision") is not None]
    if len(items) < 2:
        return {"count": 0, "items": [], "winner": None}
    candidates = items[-2:]
    winner = max(candidates, key=lambda item: (
        item["metrics"].get("precision", 0) + item["metrics"].get("recall", 0)
        - item["metrics"].get("false_positive_rate", 0)
    ))
    return {"count": len(candidates), "items": candidates, "winner": winner["version"]}


@app.post("/api/model/register")
def register_model(version: str = Query(..., max_length=50), precision: float = Query(0),
                   recall: float = Query(0), false_positive_rate: float = Query(0),
                   experiment: str = Query("a/b"), notes: str = Query("", max_length=1000)):
    metrics = {
        "precision": max(0.0, min(1.0, precision)),
        "recall": max(0.0, min(1.0, recall)),
        "false_positive_rate": max(0.0, min(1.0, false_positive_rate)),
    }
    item = model_registry.register(version, metrics, {"name": experiment}, notes)
    audit_store.record("panel", "model_register", version, metrics)
    return {"accepted": True, "item": item}


@app.post("/api/model/feedback-retrain")
def retrain_from_feedback():
    items = list(feedback_store.items)
    all_metrics = train_feedback(items)
    if not all_metrics:
        raise HTTPException(400, "Yeterli ve iki sınıflı human-feedback bulunamadı")
    for version, metrics in all_metrics.items():
        model_registry.register(f"feedback-{version}", metrics, {"name": "human-feedback"})
    audit_store.record("panel", "feedback_retrain", "feedback", {"samples": len(items)})
    return {"accepted": True, "metrics": all_metrics}


@app.get("/api/model/data-quality")
def model_data_quality():
    return data_quality(TELEMETRY_DB_FILE, source_titles())


@app.get("/api/incidents")
def incidents():
    items = incident_store.list()
    return {"count": len(items), "items": items}


@app.get("/api/notifications/settings")
def get_notification_settings():
    return {
        **notification_preferences.get(),
        "webhook_configured": alert_webhook.configured,
    }


@app.put("/api/notifications/settings")
def update_notification_settings(settings: NotificationSettingsInput):
    if settings.webhook_enabled and not alert_webhook.configured:
        raise HTTPException(400, "Webhook için SENTINEL_ALERT_WEBHOOK_URL ayarlanmalıdır")
    try:
        updated = notification_preferences.update(settings.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit_store.record("panel", "notification_preferences_update", "notifications", {
        "severities": updated["severities"],
        "sources": updated["sources"],
        "webhook_enabled": updated["webhook_enabled"],
    })
    return {**updated, "webhook_configured": alert_webhook.configured}


@app.post("/api/incidents", status_code=201)
def create_incident(
    title: str = Query(..., max_length=200),
    description: str = Query("", max_length=5000),
    assignee: str = Query("", max_length=100),
    severity: str = Query("medium", max_length=20),
    risk_score: int = Query(0, ge=0, le=100),
    address: str = Query("", max_length=100),
    mitre: str = Query("[]", max_length=10000),
):
    try:
        mitre_items = json.loads(mitre)
    except ValueError:
        raise HTTPException(400, "Geçersiz MITRE verisi")
    if not isinstance(mitre_items, list):
        raise HTTPException(400, "MITRE verisi liste olmalıdır")
    item = incident_store.create({
        "title": title,
        "description": description,
        "assignee": assignee,
        "severity": severity,
        "risk_score": risk_score,
        "address": address,
        "mitre": mitre_items,
    }, actor="panel")
    audit_store.record("panel", "incident_create", item["id"], {"title": item["title"]})
    return {"accepted": True, "item": item}


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: str, payload: IncidentUpdateInput = Body(None),
                    status: str = Query(None), assignee: str = Query(None),
                    description: str = Query(None), note: str = Query(None),
                    evidence: str = Query(None, max_length=2000)):
    update_data = payload.model_dump(exclude_unset=True) if payload else {}
    update_data.update({
        key: value for key, value in {
            "status": status,
            "assignee": assignee,
            "description": description,
            "note": note,
            "evidence": evidence,
        }.items() if value is not None and key not in update_data
    })
    update_data = {key: value for key, value in update_data.items() if value is not None}
    status = update_data.get("status")
    if status is not None and status not in INCIDENT_STATUSES:
        raise HTTPException(400, "Geçersiz incident durumu")
    try:
        item = incident_store.update(
            incident_id,
            update_data,
            actor="panel",
        )
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if item is None:
        raise HTTPException(404, "Incident bulunamadı")
    audit_store.record("panel", "incident_update", incident_id, {
        "status": item["status"],
        "assignee": item["assignee"],
    })
    return {"accepted": True, "item": item}


# SSE: bağlantı açık kalır, sunucu yeni olayları tarayıcıya kendisi gönderir.
@app.get("/api/events")
async def event_stream():
    return StreamingResponse(
        broker.stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache"},
    )


# Ana sayfa: paneli gösterir.
@app.get("/")
async def dashboard():
    return FileResponse(STATIC_DIR / "index.html")
