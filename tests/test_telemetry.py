import unittest
from datetime import datetime, timezone
from unittest import mock

from fastapi.testclient import TestClient

import web.app as web_app
from agent.telemetry_agent import (
    build_simulated_events,
    make_argument_parser,
    run as run_agent,
)
from web.telemetry import TelemetryStore


class TelemetryApiTests(unittest.TestCase):
    def setUp(self):
        self.store = TelemetryStore()
        self.store_patcher = mock.patch.object(web_app, "telemetry_store", self.store)
        self.key_patcher = mock.patch.object(web_app, "TELEMETRY_API_KEY", "test-key")
        self.store_patcher.start()
        self.key_patcher.start()
        self.addCleanup(self.store_patcher.stop)
        self.addCleanup(self.key_patcher.stop)
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1")
        self.headers = {"X-API-Key": "test-key"}

    def test_authentication_and_bad_payloads(self):
        body = {
            "event_type": "heartbeat",
            "agent_id": "agent-a",
            "hostname": "test-host",
            "os": "Linux",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.assertEqual(self.client.post("/api/telemetry/ingest", json=body).status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/telemetry/ingest", json={"event_type": "network"},
                headers=self.headers,
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                "/api/telemetry/ingest",
                content="{",
                headers={**self.headers, "Content-Type": "application/json"},
            ).status_code,
            400,
        )
        invalid_ip = {
            "event_type": "network",
            "agent_id": "agent-a",
            "hostname": "test-host",
            "os": "Linux",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": "TCP",
            "local_ip": "not-an-ip",
            "local_port": 1234,
            "remote_ip": "198.51.100.1",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "pid": None,
            "process_name": None,
        }
        self.assertEqual(
            self.client.post(
                "/api/telemetry/ingest", json=invalid_ip, headers=self.headers,
            ).status_code,
            422,
        )

    def test_ingest_is_disabled_without_configured_server_key(self):
        with mock.patch.object(web_app, "TELEMETRY_API_KEY", ""):
            response = self.client.post(
                "/api/telemetry/ingest",
                json={"event_type": "heartbeat"},
                headers=self.headers,
            )
        self.assertEqual(response.status_code, 503)

    def test_log_lines_use_existing_parser_and_brute_force_rules(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        timestamp = now.isoformat()
        line_time = now.strftime("%b %d %H:%M:%S")
        events = [{
            "event_type": "log_line",
            "agent_id": "agent-a",
            "hostname": "test-host",
            "os": "Linux",
            "timestamp": timestamp,
            "log_type": "ssh",
            "line": f"{line_time} host sshd[1]: Failed password for demo from 203.0.113.10 port 22 ssh2",
        } for _ in range(5)]
        response = self.client.post("/api/telemetry/ingest", json=events, headers=self.headers)
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(response.json()["accepted"], 5)
        summary = self.client.get("/api/telemetry/summary").json()
        self.assertEqual((summary["active_agents"], summary["total_events"], summary["telemetry_alerts"]), (1, 5, 1))
        agent = self.client.get("/api/telemetry/agents").json()["items"][0]
        self.assertEqual((agent["hostname"], agent["event_count"], agent["status"]), ("test-host", 5, "online"))
        alerts = self.client.get(
            "/api/telemetry/events?agent_id=agent-a&severity=high",
        ).json()["items"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alerts"][0]["type"], "credential_attack")

    def test_network_batch_is_filtered_and_alerted(self):
        now = datetime.now(timezone.utc).isoformat()
        batch = [{
            "event_type": "network",
            "agent_id": "agent-net",
            "hostname": "workstation",
            "os": "Windows",
            "timestamp": now,
            "protocol": "tcp",
            "local_ip": "10.0.0.5",
            "local_port": 51000 + index,
            "remote_ip": "198.51.100.5",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "pid": 42,
            "process_name": "demo.exe",
        } for index in range(30)]
        response = self.client.post("/api/telemetry/ingest", json=batch, headers=self.headers)
        self.assertEqual(response.status_code, 202, response.text)
        filtered = self.client.get(
            "/api/telemetry/events?protocol=TCP&severity=high&search=demo.exe",
        ).json()["items"]
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["alerts"][0]["type"], "connection_burst")

    def test_simulation_events_ingest_end_to_end(self):
        payload = build_simulated_events(
            {"agent_id": "demo", "hostname": "demo-host", "os": "Linux"},
            now="2026-12-30T12:00:00+00:00",
        )
        response = self.client.post("/api/telemetry/ingest", json=payload, headers=self.headers)
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(response.json()["accepted"], 3)
        event_types = {
            item["event_type"]
            for item in self.client.get("/api/telemetry/events").json()["items"]
        }
        self.assertEqual(event_types, {"log_line", "network"})

    def test_agent_simulate_cli_sends_generated_records(self):
        args = make_argument_parser().parse_args(["--api-key", "test-key", "--simulate", "--once"])
        with mock.patch("agent.telemetry_agent.IngestClient.send") as send:
            run_agent(args)
        records = send.call_args.args[0]
        self.assertEqual({item["event_type"] for item in records}, {"log_line", "network", "heartbeat"})


if __name__ == "__main__":
    unittest.main()
