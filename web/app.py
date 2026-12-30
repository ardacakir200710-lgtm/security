import asyncio
import ipaddress
import json
from datetime import datetime
from pathlib import Path
from queue import Empty, Queue
from threading import Lock

from fastapi import FastAPI
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

import detector
from config import BANS_FILE, LOG_FILES, STATIC_DIR
from ml import LogAnomalyModel
from parser import parser

app = FastAPI(title="Sentinel Security Operations")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
analysis_lock = Lock()
event_queue = Queue()
latest_results = {}
banned_ips = {}


def load_bans():
    if BANS_FILE.is_file():
        try:
            banned_ips.update(json.loads(BANS_FILE.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass


def save_bans():
    BANS_FILE.parent.mkdir(parents=True, exist_ok=True)
    BANS_FILE.write_text(json.dumps(banned_ips, ensure_ascii=False, indent=2), encoding="utf-8")


load_bans()


def event_payload(event_type, **data):
    return json.dumps({"type": event_type, **data}, ensure_ascii=False)


def build_security_report(source, parsed_logs):
    brute_force_alarms = {
        (alarm["service"], alarm["ip"]): alarm
        for alarm in detector.alarm_records
        if alarm["type"] == "BRUTE_FORCE"
    }
    grouped_events = {}
    for _, parsed in parsed_logs:
        event = parsed.get("event")
        if event not in detector.FAILED_EVENTS and event not in detector.ALERT_EVENTS:
            continue

        service = parsed.get("service")
        ip = parsed.get("ip")
        event_type = "failed_login" if event in detector.FAILED_EVENTS else event
        key = (service, ip, event_type)
        item = grouped_events.setdefault(key, {
            "service": service,
            "ip": ip,
            "event": event_type,
            "count": 0,
            "timestamp": None,
            "message": "",
            "username": None,
            "port": None,
            "level": None,
        })
        item["count"] += 1
        timestamp = parsed.get("timestamp")
        if timestamp and (item["timestamp"] is None or timestamp > item["timestamp"]):
            item["timestamp"] = timestamp
            item["message"] = parsed.get("message", "")
            item["username"] = parsed.get("username")
            item["port"] = parsed.get("port")
            item["level"] = parsed.get("level")

    report = []
    for (service, ip, event), item in grouped_events.items():
        alarm = brute_force_alarms.get((service, ip)) if event == "failed_login" else None
        report_type = (
            "BRUTE_FORCE" if alarm else
            "FORBIDDEN_ACCESS" if event == "forbidden_access" else
            event
        )
        item.update({
            "type": report_type,
            "severity": alarm["severity"] if alarm else {
                "CRITICAL": "critical",
                "FATAL": "critical",
                "ERROR": "high",
                "WARNING": "medium",
            }.get(item["level"], "high" if event == "forbidden_access" else "medium"),
            "source": source,
            "timestamp": item["timestamp"].isoformat(sep=" ") if item["timestamp"] else None,
        })
        if alarm:
            item["attempts_in_window"] = alarm["attempts"]
            item["window_seconds"] = detector.rules.TIME_WINDOW.total_seconds()
        report.append(item)
    return report


def analyze_source(title, service_type, path, ml_model):
    detector.reset_analysis_state()
    parsed_count = unmatched_count = 0
    parsed_logs = []
    event_queue.put(event_payload("source_start", title=title))
    try:
        with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
            total = sum(1 for _ in handle)
            handle.seek(0)
            for line_number, line in enumerate(handle, start=1):
                parsed = parser(service_type, line)
                if not parsed:
                    unmatched_count += 1
                else:
                    parsed_count += 1
                    detector.analyze(parsed)
                    parsed_logs.append((line_number, parsed))
                if line_number % 25 == 0 or line_number == total:
                    event_queue.put(event_payload("progress", title=title, line=line_number, total=total, parsed=parsed_count))
    except OSError as exc:
        event_queue.put(event_payload("source_error", title=title, error=str(exc)))
        return

    predictions = ml_model.predict_batch([parsed for _, parsed in parsed_logs])
    ml_anomalies = []
    for (line_number, parsed), prediction in zip(parsed_logs, predictions):
        if prediction["is_anomaly"]:
            ml_anomalies.append({
                "line": line_number,
                "event": parsed.get("event"),
                "score": prediction["score"],
                "reason": prediction["reason"],
                "ban_recommended": prediction["ban_recommended"],
                "confidence": prediction["confidence"],
                "timestamp": parsed.get("timestamp").isoformat() if parsed.get("timestamp") else None,
                "service": service_type,
                "source": title,
                "ip": parsed.get("ip"),
                "message": parsed.get("message"),
            })

    events = {event: count for (service, event), count in sorted(detector.event_counts.items()) if service == service_type}
    suspicious = {event: count for event, count in events.items() if event in detector.FAILED_EVENTS or event in detector.ALERT_EVENTS}
    security_report = build_security_report(title, parsed_logs)
    result = {
        "title": title,
        "parsed": parsed_count,
        "unmatched": unmatched_count,
        "warning": detector.level_counts.get((service_type, "WARNING"), 0),
        "error": detector.level_counts.get((service_type, "ERROR"), 0),
        "events": events,
        "suspicious": suspicious,
        "security_report": security_report,
        "alarm_count": len(security_report),
        "ml_anomalies": ml_anomalies[:50],
        "ml_anomaly_count": len(ml_anomalies),
        "ban_recommendations": [item for item in ml_anomalies if item["ban_recommended"]][:20],
    }
    latest_results[title] = result
    event_queue.put(event_payload("source_complete", title=title, result=result))


def run_all_sources():
    if not analysis_lock.acquire(blocking=False):
        event_queue.put(event_payload("analysis_busy"))
        return
    try:
        model = LogAnomalyModel()
        try:
            model.load()
        except (FileNotFoundError, ValueError):
            model.train(LOG_FILES)
        latest_results.clear()
        event_queue.put(event_payload("analysis_start"))
        for title, (service_type, path) in LOG_FILES.items():
            analyze_source(title, service_type, path, model)
        event_queue.put(event_payload("analysis_complete"))
    finally:
        analysis_lock.release()


@app.get("/api/status")
async def status():
    return {"running": analysis_lock.locked(), "sources": latest_results}


@app.post("/api/analyze")
async def analyze():
    if analysis_lock.locked():
        return {"accepted": False, "message": "Analiz zaten calisiyor"}
    asyncio.create_task(asyncio.to_thread(run_all_sources))
    return {"accepted": True}


@app.get("/api/bans")
async def bans():
    return {"count": len(banned_ips), "items": sorted(banned_ips.values(), key=lambda item: item["banned_at"], reverse=True)}


@app.post("/api/bans/{ip}")
async def ban_ip(ip: str, reason: str = "Web panelinden manuel ban"):
    try:
        normalized_ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"accepted": False, "message": "Gecersiz IP adresi"}
    banned_ips[normalized_ip] = {"ip": normalized_ip, "reason": reason, "banned_at": datetime.now().astimezone().isoformat(), "status": "active"}
    save_bans()
    return {"accepted": True, "item": banned_ips[normalized_ip]}


@app.delete("/api/bans/{ip}")
async def unban_ip(ip: str):
    try:
        normalized_ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return {"accepted": False, "message": "Gecersiz IP adresi"}
    removed = banned_ips.pop(normalized_ip, None)
    if removed:
        save_bans()
    return {"accepted": removed is not None, "ip": normalized_ip}


@app.get("/api/events")
async def event_stream():
    async def stream():
        yield ": connected\n\n"
        while True:
            try:
                yield f"data: {event_queue.get_nowait()}\n\n"
            except Empty:
                await asyncio.sleep(0.15)
    return StreamingResponse(stream(), media_type="text/event-stream")


@app.get("/")
async def dashboard():
    return FileResponse(STATIC_DIR / "index.html")
