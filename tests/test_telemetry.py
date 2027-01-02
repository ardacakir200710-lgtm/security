import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
from unittest import mock

from fastapi.testclient import TestClient

import web.app as web_app
from agent.log_simulator import generate_ddos_lines
from agent.telemetry_agent import (
    build_simulated_events,
    make_argument_parser,
    run as run_agent,
)
from web.auth import AuthStore
from web.telemetry import TelemetryStore


class TelemetryApiTests(unittest.TestCase):
    def setUp(self):
        self.store = TelemetryStore()
        self.store_patcher = mock.patch.object(web_app, "telemetry_store", self.store)
        self.key_patcher = mock.patch.object(web_app, "TELEMETRY_API_KEY", "test-key")
        self.store_patcher.start()
        self.key_patcher.start()
        self.addCleanup(self.store.close)
        self.addCleanup(self.store_patcher.stop)
        self.addCleanup(self.key_patcher.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        auth_store = AuthStore(
            Path(directory.name) / "auth.sqlite3",
            Path(directory.name) / ".auth-secret",
        )
        auth_store.add_user("operator", "test-password-long-enough")
        self.addCleanup(auth_store.close)
        self.auth_store_patcher = mock.patch.object(web_app, "auth_store", auth_store)
        self.auth_store_patcher.start()
        self.addCleanup(self.auth_store_patcher.stop)
        self.auth_state_patcher = mock.patch.object(
            web_app.app.state, "auth_store", auth_store,
        )
        self.auth_state_patcher.start()
        self.addCleanup(self.auth_state_patcher.stop)
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1")
        response = self.client.post(
            "/api/auth/login",
            json={"username": "operator", "password": "test-password-long-enough"},
        )
        self.assertEqual(response.status_code, 200, response.text)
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
        self.assertEqual(
            self.client.get("/api/telemetry/events?event_type=invalid").status_code,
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

    def test_ingest_api_key_works_without_a_panel_session(self):
        self.client.cookies.clear()
        response = self.client.post(
            "/api/telemetry/ingest",
            json={
                "event_type": "heartbeat",
                "agent_id": "agent-a",
                "hostname": "test-host",
                "os": "Linux",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(self.client.get("/api/telemetry/summary").status_code, 401)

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

    def _log_batch(self, log_type, lines):
        return [{
            "event_type": "log_line",
            "agent_id": "agent-a",
            "hostname": "test-host",
            "os": "Linux",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "log_type": log_type,
            "line": line,
        } for line in lines]

    def _ingest(self, events):
        for start in range(0, len(events), 100):
            response = self.client.post(
                "/api/telemetry/ingest", json=events[start:start + 100], headers=self.headers,
            )
            self.assertEqual(response.status_code, 202, response.text)
        return self.client.get("/api/telemetry/findings").json()["items"]

    def test_live_brute_force_becomes_finding_and_notifies_panel(self):
        line = "Dec 30 12:00:00 host sshd[1]: Failed password for demo from 203.0.113.10 port 22 ssh2"
        with (
            mock.patch.object(web_app.broker, "publish") as publish,
            mock.patch.object(web_app.alert_webhook, "deliver") as deliver,
        ):
            items = self._ingest(self._log_batch("ssh", [line] * 5))
        publish.assert_called_once()
        self.assertEqual(publish.call_args.args, ("telemetry_findings",))
        self.assertEqual(publish.call_args.kwargs["new_alerts"][0]["source"], "OpenSSH")
        deliver.assert_called_once()
        self.assertEqual(deliver.call_args.args[0][0]["source"], "OpenSSH")
        self.assertEqual(len(items), 1)
        self.assertEqual(
            (items[0]["type"], items[0]["ip"], items[0]["source"], items[0]["count"], items[0]["live"]),
            ("BRUTE_FORCE", "203.0.113.10", "OpenSSH", 5, True),
        )
        self.assertEqual((items[0]["severity"], items[0]["risk_score"]), ("high", 73))

    def test_brute_force_finding_has_attempt_chart_and_rule_based_ban_recommendation(self):
        lines = [f"Dec 30 12:{minute:02}:{second:02} host sshd[1]: Failed password for user{second} "
                 f"from {ip} port 22 ssh2"
                 for ip in ("8.8.8.8", "10.0.0.5") for minute, count in ((1, 6), (7, 3)) for second in range(count)]
        self._ingest([{**item, "utc_offset_minutes": 0} for item in self._log_batch("ssh", lines)])
        result = self.client.get("/api/telemetry/findings").json()
        item, = [item for item in result["items"] if item["ip"] == "8.8.8.8"]
        self.assertEqual([(entry["start"][11:16], entry["count"]) for entry in item["attempts_by_interval"]],
                         [("12:00", 6), ("12:05", 3)])
        self.assertEqual((len(item["activities"]), item["activities"][0]["username"]), (9, "user0"))
        # İç ağ adresi bulgu olarak görünür ama banlanması önerilmez; ML analizi gerekmez.
        recommendation, = result["ban_recommendations"]
        self.assertEqual((recommendation["ip"], recommendation["confirmed"]), ("8.8.8.8", True))

    def test_brute_force_chart_includes_all_stored_historical_intervals(self):
        lines = [
            f"Dec 30 12:{minute + 1:02}:{second:02} host sshd[1]: Failed password for user{second} "
            f"from 8.8.8.8 port 22 ssh2"
            for minute in range(0, 30, 5)
            for second in range(6)
        ]
        self._ingest([{**item, "utc_offset_minutes": 0} for item in self._log_batch("ssh", lines)])
        findings = self.client.get("/api/telemetry/findings").json()["items"]
        finding, = [item for item in findings if item["ip"] == "8.8.8.8"]
        self.assertEqual(
            [item["start"][11:16] for item in finding["attempts_by_interval"]],
            ["12:00", "12:05", "12:10", "12:15", "12:20", "12:25"],
        )

    def test_other_finding_types_have_history_and_restore_it_after_restart(self):
        lines = [
            "2016-09-28 04:30:30, Info  SEC  Audit Failure Source Network Address: 1.2.3.4",
            "2016-09-28 04:35:30, Info  SEC  Audit Failure Source Network Address: 1.2.3.4",
        ]
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "telemetry.sqlite3"
            store = TelemetryStore(database)
            try:
                store.ingest_batch(self._log_batch("windows", lines))
                finding, = store.findings()["items"]
                self.assertEqual(finding["type"], "windows_audit_failure")
                intervals = [
                    datetime.fromisoformat(item["start"])
                    for item in finding["history_by_interval"]
                ]
                self.assertEqual(len(intervals), 2)
                self.assertEqual(intervals[1] - intervals[0], timedelta(minutes=5))
            finally:
                store.close()

            with sqlite3.connect(database) as connection:
                key, raw_finding = connection.execute(
                    "SELECT finding_key, finding_json FROM telemetry_findings",
                ).fetchone()
                old_finding = json.loads(raw_finding)
                old_finding.pop("history")
                connection.execute(
                    "UPDATE telemetry_findings SET finding_json = ? WHERE finding_key = ?",
                    (json.dumps(old_finding), key),
                )

            restored_store = TelemetryStore(database)
            try:
                finding, = restored_store.findings()["items"]
                intervals = [
                    datetime.fromisoformat(item["start"])
                    for item in finding["history_by_interval"]
                ]
                self.assertEqual(len(intervals), 2)
                self.assertEqual(intervals[1] - intervals[0], timedelta(minutes=5))
            finally:
                restored_store.close()

    def test_mistyped_password_is_not_reported_and_pam_line_is_not_duplicated(self):
        prefix = "Dec 30 12:00:00 host sshd[1]: "
        failed = prefix + "Failed password for bob from 1.2.3.4 port 22 ssh2"
        pam = prefix + "pam_unix(sshd:auth): authentication failure; logname= rhost=1.2.3.4  user=bob"
        for lines, expected in (
            ([pam, failed], []),
            ([pam, failed] * 3, ["failed_login"]),
            ([pam, failed] * 5, ["BRUTE_FORCE"]),
            ([pam] * 3, ["pam_authentication_failures"]),
        ):
            store = TelemetryStore()
            try:
                store.ingest_batch(self._log_batch("ssh", lines))
                self.assertEqual([item["type"] for item in store.findings()["items"]], expected)
            finally:
                store.close()

    def test_old_log_read_at_once_does_not_become_brute_force(self):
        # Saatlere yayılmış 10 hatalı parola, --from-start ile tek seferde okunur.
        lines = [f"Dec 30 {hour:02}:00:00 host sshd[1]: Failed password for bob from 203.0.113.10 port 22 ssh2"
                 for hour in range(10)]
        items = self._ingest(self._log_batch("ssh", lines))
        # Hızlı brute-force değildir; 10 denemeye ulaştığı için yavaş brute-force sayılır.
        self.assertEqual({item["type"] for item in items}, {"failed_login", "slow_brute_force"})
        self.assertEqual(self.client.get("/api/telemetry/summary").json()["telemetry_alerts"], 1)

    def test_slow_brute_force_continues_after_restart_and_recommends_ban(self):
        lines = [f"Dec 30 {hour:02}:00:00 host sshd[1]: Failed password for bob from 8.8.8.8 port 22 ssh2"
                 for hour in range(10)]
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "telemetry.sqlite3"
            store = TelemetryStore(database)
            store.ingest_batch(self._log_batch("ssh", lines[:9]))
            self.assertEqual(store.findings()["ban_recommendations"], [])
            store.close()
            store = TelemetryStore(database)
            self.addCleanup(store.close)
            store.ingest_batch(self._log_batch("ssh", lines[9:]))
            recommendation, = store.findings()["ban_recommendations"]
            self.assertEqual((recommendation["ip"], recommendation["confirmed"]), ("8.8.8.8", True))
            self.assertIn("24 saatte 10 başarısız giriş", recommendation["reasons"][0])

    def test_line_time_is_converted_with_agent_offset(self):
        def times(log_type, line, **extra):
            store = TelemetryStore()
            try:
                store.ingest_batch([{**record, **extra} for record in self._log_batch(log_type, [line])])
                entry, = store.events()["items"]
                return entry["timestamp"], entry["received_at"]
            finally:
                store.close()

        windows = "2026-12-30 12:00:00, Info  CBS  Service started"
        access = '192.0.2.1 - - [30/Dec/2026:12:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "x"'
        self.assertEqual(times("windows", windows, utc_offset_minutes=180)[0], "2026-12-30T09:00:00+00:00")
        # Dilimini kendisi yazan satırda ajanın farkı ikinci kez uygulanmaz.
        self.assertEqual(times("apache", access, utc_offset_minutes=-300)[0], "2026-12-30T09:00:00+00:00")
        self.assertEqual(
            times("windows", windows)[0],
            datetime(2026, 12, 30, 12).astimezone(timezone.utc).isoformat(timespec="seconds"))
        # Saati bozuk cihazın yılı pencere hesabını taşırmasın diye okunma zamanı kullanılır.
        for year in ("0001", "9999"):
            timestamp, received_at = times("windows", windows.replace("2026", year), utc_offset_minutes=180)
            self.assertEqual(timestamp[:10], received_at[:10])

    def test_invalid_utc_offset_is_rejected(self):
        record, = self._log_batch("windows", ["2026-12-30 12:00:00, Info  CBS  x"])
        for value in (True, "180", 1440):
            response = self.client.post(
                "/api/telemetry/ingest", json={**record, "utc_offset_minutes": value}, headers=self.headers)
            self.assertEqual(response.status_code, 422, value)

    def test_reverse_dns_warning_needs_ssh_correlation_in_live_stream(self):
        prefix = "Dec 30 12:00:00 host sshd[1]: "
        dns = prefix + (
            "reverse mapping checking getaddrinfo for x.example.com [203.0.113.10] failed - POSSIBLE BREAK-IN ATTEMPT!"
        )
        self.assertEqual(self._ingest(self._log_batch("ssh", [dns])), [])
        self.assertEqual(self.client.get("/api/telemetry/summary").json()["telemetry_alerts"], 0)

        items = self._ingest(self._log_batch("ssh", [prefix + "Invalid user admin from 203.0.113.10", dns]))
        recon, = [item for item in items if item["type"] == "ssh_reconnaissance"]
        self.assertEqual((recon["severity"], recon["mitre"][0]["id"]), ("low", "T1595"))
        self.assertEqual(self.client.get("/api/telemetry/summary").json()["telemetry_alerts"], 1)

    def test_single_errors_and_loopback_connections_do_not_alert(self):
        access = '192.0.2.21 - - [30/Dec/2026:12:00:00 +0000] "GET /x HTTP/1.1" {} 1 "-" "x"'
        failed = "Dec 30 12:00:00 host sshd[1]: Failed password for bob from 203.0.113.10 port 22 ssh2"
        network = [{
            "event_type": "network", "agent_id": "agent-a", "hostname": "test-host", "os": "Linux",
            "timestamp": datetime.now(timezone.utc).isoformat(), "protocol": "TCP",
            "local_ip": "127.0.0.1", "local_port": 40000 + index, "remote_ip": "127.0.0.1",
            "remote_port": 8080, "status": "ESTABLISHED", "pid": 1, "process_name": "agent",
        } for index in range(40)]
        lines = [access.format(status) for status in (401, 403, 500, 503)]
        items = self._ingest(
            self._log_batch("apache", lines) + self._log_batch("ssh", [failed]) + network
        )
        self.assertEqual(items, [])
        self.assertEqual(self.client.get("/api/telemetry/summary").json()["telemetry_alerts"], 0)

    def test_normal_lines_produce_no_finding_or_notification(self):
        line = '192.0.2.21 - - [30/Dec/2026:12:00:00 +0000] "GET /health HTTP/1.1" 200 128 "-" "x"'
        with mock.patch.object(web_app.broker, "publish") as publish:
            self.assertEqual(self._ingest(self._log_batch("apache", [line])), [])
        publish.assert_not_called()

    def test_repeated_ddos_refreshes_existing_finding(self):
        lines = list(generate_ddos_lines())
        first = [item for item in self._ingest(self._log_batch("apache", lines))
                 if item["type"] == "possible_ddos"]
        self.assertEqual([(item["remote_host"], item["ip"]) for item in first], [("test-host", None)])
        version = self.store.findings_version
        second = [item for item in self._ingest(self._log_batch("apache", lines))
                  if item["type"] == "possible_ddos"]
        self.assertEqual(len(second), 1)
        self.assertGreater(second[0]["count"], first[0]["count"])
        self.assertGreater(self.store.findings_version, version)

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
        self.assertEqual(filtered[0]["alerts"][0]["source"], "Endpoint Telemetry")

    def test_network_state_changes_on_one_socket_do_not_trigger_burst(self):
        now = datetime.now(timezone.utc).isoformat()
        statuses = ("ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "closed")
        records = [{
            "event_type": "network",
            "agent_id": "agent-net",
            "hostname": "workstation",
            "os": "Linux",
            "timestamp": now,
            "protocol": "TCP",
            "local_ip": "10.0.0.5",
            "local_port": 51000,
            "remote_ip": "198.51.100.5",
            "remote_port": 443,
            "status": statuses[index % len(statuses)],
            "pid": 42,
            "process_name": "demo.exe",
        } for index in range(40)]

        for offset in range(0, len(records), 100):
            response = self.client.post(
                "/api/telemetry/ingest",
                json=records[offset:offset + 100],
                headers=self.headers,
            )
            self.assertEqual(response.status_code, 202, response.text)

        self.assertEqual(
            self.client.get("/api/telemetry/summary").json()["telemetry_alerts"],
            0,
        )

    def test_single_outbound_ssh_connection_is_not_a_security_alert(self):
        response = self.client.post(
            "/api/telemetry/ingest",
            json={
                "event_type": "network",
                "agent_id": "agent-net",
                "hostname": "workstation",
                "os": "Linux",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "protocol": "TCP",
                "local_ip": "10.0.0.5",
                "local_port": 51000,
                "remote_ip": "198.51.100.5",
                "remote_port": 22,
                "status": "ESTABLISHED",
                "pid": 42,
                "process_name": "demo.exe",
            },
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(
            self.client.get("/api/telemetry/summary").json()["telemetry_alerts"],
            0,
        )

    def test_syn_sent_connections_are_not_counted_as_failures(self):
        now = datetime.now(timezone.utc).isoformat()
        records = [{
            "event_type": "network",
            "agent_id": "agent-net",
            "hostname": "workstation",
            "os": "Linux",
            "timestamp": now,
            "protocol": "TCP",
            "local_ip": "10.0.0.5",
            "local_port": 51000 + index,
            "remote_ip": "198.51.100.5",
            "remote_port": 443,
            "status": "SYN_SENT",
            "pid": 42,
            "process_name": "demo.exe",
        } for index in range(10)]
        response = self.client.post(
            "/api/telemetry/ingest", json=records, headers=self.headers,
        )

        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(
            self.client.get("/api/telemetry/summary").json()["telemetry_alerts"],
            0,
        )

    def test_out_of_order_network_events_do_not_count_future_connections(self):
        requests = [{
            "event_type": "network",
            "agent_id": "agent-net",
            "hostname": "workstation",
            "os": "Linux",
            "timestamp": (datetime(2026, 1, 1, tzinfo=timezone.utc)
                          + timedelta(seconds=index)).isoformat(),
            "protocol": "TCP",
            "local_ip": "10.0.0.5",
            "local_port": 51000 + index,
            "remote_ip": "198.51.100.5",
            "remote_port": 443,
            "status": "ESTABLISHED",
            "pid": 42,
            "process_name": "demo.exe",
        } for index in range(30)]

        for request in reversed(requests):
            response = self.client.post(
                "/api/telemetry/ingest", json=request, headers=self.headers,
            )
            self.assertEqual(response.status_code, 202, response.text)

        self.assertEqual(
            self.client.get("/api/telemetry/summary").json()["telemetry_alerts"],
            0,
        )

        later = {**requests[0], "timestamp": (
            datetime(2026, 1, 1, tzinfo=timezone.utc)
            + timedelta(seconds=30)
        ).isoformat()}
        response = self.client.post(
            "/api/telemetry/ingest", json=later, headers=self.headers,
        )
        self.assertEqual(response.status_code, 202, response.text)
        self.assertEqual(
            self.client.get("/api/telemetry/summary").json()["telemetry_alerts"],
            1,
        )

    def test_distributed_http_burst_alerts_from_access_logs(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        records = [{
            "event_type": "log_line",
            "event_id": f"ddos-{index}",
            "agent_id": "agent-web",
            "hostname": "web-server",
            "os": "Linux",
            "timestamp": now.isoformat(),
            "log_type": "apache",
            "line": line,
        } for index, line in enumerate(generate_ddos_lines(now))]

        for offset in range(0, len(records), 100):
            response = self.client.post(
                "/api/telemetry/ingest",
                json=records[offset:offset + 100],
                headers=self.headers,
            )
            self.assertEqual(response.status_code, 202, response.text)

        for offset in range(0, len(records), 100):
            response = self.client.post(
                "/api/telemetry/ingest",
                json=records[offset:offset + 100],
                headers=self.headers,
            )
            self.assertEqual(response.status_code, 202, response.text)
            self.assertEqual(response.json()["accepted"], 0)
            self.assertEqual(response.json()["duplicates"], len(records[offset:offset + 100]))

        summary = self.client.get("/api/telemetry/summary").json()
        self.assertEqual(summary["total_events"], 600)
        self.assertEqual(summary["telemetry_alerts"], 1)
        alerts = self.client.get(
            "/api/telemetry/events?severity=high",
        ).json()["items"]
        self.assertEqual(alerts[0]["alerts"][0]["type"], "possible_ddos")
        searched = self.client.get(
            "/api/telemetry/events?search=possible_ddos",
        ).json()["items"]
        self.assertEqual(searched[0]["alerts"][0]["type"], "possible_ddos")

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
        network_events = self.client.get(
            "/api/telemetry/events?event_type=network",
        ).json()["items"]
        log_events = self.client.get(
            "/api/telemetry/events?event_type=log_line",
        ).json()["items"]
        self.assertEqual({item["event_type"] for item in network_events}, {"network"})
        self.assertEqual({item["event_type"] for item in log_events}, {"log_line"})

    def test_telemetry_events_findings_and_deduplication_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "telemetry.sqlite3"
            timestamp = datetime.now(timezone.utc).isoformat()
            line_time = datetime.now().strftime("%b %d %H:%M:%S")
            records = [{
                "event_type": "log_line",
                "event_id": f"persistent-{index}",
                "agent_id": "agent-a",
                "hostname": "test-host",
                "os": "Linux",
                "timestamp": timestamp,
                "log_type": "ssh",
                "line": (
                    f"{line_time} host sshd[1]: Failed password for demo "
                    "from 203.0.113.10 port 22 ssh2"
                ),
            } for index in range(5)]
            store = TelemetryStore(db_path)
            self.assertEqual(store.ingest_batch(records)["accepted"], 5)
            store.close()

            restored = TelemetryStore(db_path)
            self.addCleanup(restored.close)
            self.assertEqual(restored.summary()["total_events"], 5)
            self.assertEqual(restored.summary()["telemetry_alerts"], 1)
            self.assertEqual(restored.events()["count"], 5)
            self.assertEqual(restored.findings()["count"], 1)
            self.assertEqual(
                restored.ingest_batch(records),
                {"accepted": 0, "duplicates": 5, "alerts": 0},
            )

    def test_agent_simulate_cli_sends_generated_records(self):
        args = make_argument_parser().parse_args(["--api-key", "test-key", "--simulate", "--once"])
        with mock.patch("agent.telemetry_agent.IngestClient.send") as send:
            run_agent(args)
        records = send.call_args.args[0]
        self.assertEqual({item["event_type"] for item in records}, {"log_line", "network", "heartbeat"})


if __name__ == "__main__":
    unittest.main()
