# Programın giriş noktası: "python main.py" web sunucusunu başlatır.
import os
import subprocess
import sys

import uvicorn

from agent.log_simulator import LiveLogSimulator
from config import (
    BASE_DIR, HOST, JOURNALCTL_ENABLED, LIVE_LOG_DIR, LIVE_LOG_FILES, LOG_MODE,
    LOG_SOURCES_FILE, PORT, TELEMETRY_API_KEY,
)
from web.app import app, broker


class SentinelUvicornServer(uvicorn.Server):
    def handle_exit(self, sig, frame):
        broker.close()
        super().handle_exit(sig, frame)


def start_telemetry_agent():
    if os.environ.get("SENTINEL_AUTO_START_AGENT", "1").strip().lower() in {
        "0", "false", "no", "off",
    }:
        print("Otomatik telemetri ajanı devre dışı.", file=sys.stderr)
        return None
    if not TELEMETRY_API_KEY:
        print(
            "Telemetri ajanı başlatılmadı: SENTINEL_TELEMETRY_API_KEY ayarlı değil.",
            file=sys.stderr,
        )
        return None

    agent_host = HOST
    if agent_host == "0.0.0.0":
        agent_host = "127.0.0.1"
    elif agent_host == "::":
        agent_host = "[::1]"
    elif ":" in agent_host and not agent_host.startswith("["):
        agent_host = f"[{agent_host}]"

    command = [
        sys.executable,
        "-m",
        "agent.telemetry_agent",
        "--api-url",
        f"http://{agent_host}:{PORT}",
        "--network",
        "--sources-file",
        str(LOG_SOURCES_FILE),
    ]
    if LIVE_LOG_FILES:
        command.append("--log-tail")
        for title, (log_type, path) in LIVE_LOG_FILES.items():
            command.extend(["--log-source", f"{title}={log_type}={path}"])
    if JOURNALCTL_ENABLED:
        command.append("--journalctl")

    try:
        agent_environment = os.environ.copy()
        agent_environment["SENTINEL_TELEMETRY_API_KEY"] = TELEMETRY_API_KEY
        process = subprocess.Popen(
            command,
            cwd=BASE_DIR,
            stdin=subprocess.DEVNULL,
            env=agent_environment,
        )
    except OSError as exc:
        print(f"Telemetri ajanı başlatılamadı: {exc}", file=sys.stderr)
        return None

    print(f"Telemetri ajanı otomatik başlatıldı (PID {process.pid}).")
    return process


def start_log_simulator():
    if LOG_MODE != "simulated":
        return None
    interval = os.environ.get("SENTINEL_SIMULATOR_INTERVAL", "5")
    parsed_interval = float(interval)
    if parsed_interval <= 0:
        raise ValueError("SENTINEL_SIMULATOR_INTERVAL sıfırdan büyük olmalıdır")
    scenario = os.environ.get("SENTINEL_SIMULATOR_SCENARIO", "mixed").strip().lower()
    if scenario not in {"normal", "mixed"}:
        raise ValueError("SENTINEL_SIMULATOR_SCENARIO normal veya mixed olmalıdır")
    command = [
        sys.executable,
        "-m",
        "agent.log_simulator",
        "--output-dir",
        str(LIVE_LOG_DIR),
        "--interval",
        str(parsed_interval),
        "--scenario",
        scenario,
    ]
    try:
        LiveLogSimulator(LIVE_LOG_DIR, parsed_interval).initialize()
        process = subprocess.Popen(
            command,
            cwd=BASE_DIR,
            stdin=subprocess.DEVNULL,
        )
    except OSError as exc:
        print(f"Canlı log simülatörü başlatılamadı: {exc}", file=sys.stderr)
        return None
    print(f"Canlı log simülatörü başlatıldı (PID {process.pid}).")
    return process


def _stop_child_process(process):
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def stop_telemetry_agent(process):
    _stop_child_process(process)


def stop_log_simulator(process):
    _stop_child_process(process)


# Bu blok yalnızca dosya doğrudan çalıştırılınca işler, import edilince işlemez.
if __name__ == "__main__":
    simulator_process = start_log_simulator()
    if LOG_MODE == "system" and not LIVE_LOG_FILES and not JOURNALCTL_ENABLED:
        print(
            "Gerçek sistem logu bulunamadı; ajan ağ metadatasını ve panelden eklenen kaynakları izleyecek.",
            file=sys.stderr,
        )
    agent_process = start_telemetry_agent()
    try:
        server = SentinelUvicornServer(uvicorn.Config(
            app, host=HOST, port=PORT, timeout_graceful_shutdown=3,
        ))
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        broker.close()
        try:
            stop_telemetry_agent(agent_process)
        finally:
            stop_log_simulator(simulator_process)
