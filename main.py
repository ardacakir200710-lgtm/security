# Programın giriş noktası: "python main.py" web sunucusunu başlatır.
import os
import subprocess
import sys

import uvicorn

from config import BASE_DIR, HOST, LOG_FILES, PORT, TELEMETRY_API_KEY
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
    ]
    if LOG_FILES:
        command.append("--log-tail")
        for log_type, path in LOG_FILES.values():
            command.extend(["--log-file", f"{log_type}={path}"])

    try:
        process = subprocess.Popen(
            command,
            cwd=BASE_DIR,
            stdin=subprocess.DEVNULL,
        )
    except OSError as exc:
        print(f"Telemetri ajanı başlatılamadı: {exc}", file=sys.stderr)
        return None

    print(f"Telemetri ajanı otomatik başlatıldı (PID {process.pid}).")
    return process


def stop_telemetry_agent(process):
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


# Bu blok yalnızca dosya doğrudan çalıştırılınca işler, import edilince işlemez.
if __name__ == "__main__":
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
        stop_telemetry_agent(agent_process)
