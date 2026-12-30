import asyncio

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from config import ALLOWED_HOSTS, BANS_FILE, LOG_FILES, STATIC_DIR
from ip_utils import is_bannable_ip, normalize_ip

from .analysis import AnalysisRunner
from .bans import BanStore
from .events import EventBroker
from .security import protect_panel

# Web sunucusu ve API adresleri. Asıl iş analysis, bans, events ve security modüllerindedir.
app = FastAPI(title="Sentinel Security Operations")
# Ara katmanlar (middleware) her istekte, adres fonksiyonundan önce çalışır:
# önce Host başlığı, sonra parola ve istek kaynağı denetlenir.
app.middleware("http")(protect_panel)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Bu üç nesne sunucu açılırken bir kez oluşturulur ve tüm istekler tarafından paylaşılır.
broker = EventBroker()
runner = AnalysisRunner(LOG_FILES, broker)
ban_store = BanStore(BANS_FILE)
# asyncio görevleri yalnızca zayıf referansla tutar; bitene kadar burada saklanırlar.
background_tasks = set()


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


@app.post("/api/analyze", status_code=202)
async def analyze(retrain: bool = False):
    """Analizi arka planda başlatır; retrain=true modeli de yeniden eğitir."""
    if not runner.try_start():
        raise HTTPException(409, "Analiz zaten çalışıyor")
    # Analiz uzun sürdüğü için ayrı iş parçacığında çalışır; istemciye hemen yanıt verilir.
    task = asyncio.create_task(asyncio.to_thread(runner.run, retrain))
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return {"accepted": True}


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
    return {"accepted": True, "item": ban_store.add(normalized_ip, reason)}


@app.delete("/api/bans/{ip}")
def unban_ip(ip: str):
    normalized_ip = require_ip(ip)
    if not ban_store.remove(normalized_ip):
        raise HTTPException(404, "Ban bulunamadı")
    return {"accepted": True, "ip": normalized_ip}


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
