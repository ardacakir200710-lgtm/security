# API, ban listesi, analiz akışı ve canlı olay yayınının testleri.
import asyncio
import json
import logging
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import config
from detector import Detector
import web.app as web_app
from config import LOG_FILES
from parser import parse_line
from web.analysis import AnalysisRunner, build_security_report
from web.auth import AuthStore
from web.bans import BanStore
from web.events import EventBroker
from web.incidents import IncidentStore
from web.ops import AuditStore, FeedbackStore, ModelRegistry
from web.worker import WorkerAnalysisRunner, data_quality, train_feedback


# Her teste silinecek bir geçici klasör verir ve beklenen hata loglarını susturur.
class TemporaryDirectoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)


class ApiTests(TemporaryDirectoryTest):
    def setUp(self):
        super().setUp()
        auth_store = AuthStore(
            self.directory / "auth.sqlite3",
            self.directory / ".auth-secret",
        )
        auth_store.add_user("operator", "test-password-long-enough")
        self.addCleanup(auth_store.close)
        auth_store_patcher = mock.patch.object(web_app, "auth_store", auth_store)
        auth_store_patcher.start()
        self.addCleanup(auth_store_patcher.stop)
        auth_state_patcher = mock.patch.object(web_app.app.state, "auth_store", auth_store)
        auth_state_patcher.start()
        self.addCleanup(auth_state_patcher.stop)
        # Testler gerçek data/bans.json yerine geçici bir ban listesi kullanır.
        patcher = mock.patch.object(web_app, "ban_store", BanStore(self.directory / "bans.json"))
        patcher.start()
        self.addCleanup(patcher.stop)
        # Aynı şekilde gerçek data/audit.json dosyasına da yazılmaz.
        audit_patcher = mock.patch.object(web_app, "audit_store", AuditStore(self.directory / "audit.json"))
        audit_patcher.start()
        self.addCleanup(audit_patcher.stop)
        for name, store in (
            ("incident_store", IncidentStore(self.directory / "incidents.json")),
            ("feedback_store", FeedbackStore(self.directory / "feedback.json")),
            ("model_registry", ModelRegistry(self.directory / "registry.json")),
        ):
            store_patcher = mock.patch.object(web_app, name, store)
            store_patcher.start()
            self.addCleanup(store_patcher.stop)
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1")
        response = self.client.post(
            "/api/auth/login",
            json={"username": "operator", "password": "test-password-long-enough"},
        )
        self.assertEqual(response.status_code, 200, response.text)

    def test_ban_lifecycle(self):
        self.assertEqual(self.client.post("/api/bans/1.2.3.4").status_code, 200)
        self.assertEqual(self.client.get("/api/bans").json()["count"], 1)
        self.assertEqual(self.client.delete("/api/bans/1.2.3.4").status_code, 200)
        self.assertEqual(self.client.delete("/api/bans/1.2.3.4").status_code, 404)

    def test_feedback_is_passed_to_next_analysis(self):
        query = {"label": "expected", "log_type": "ssh", "message": "session opened"}
        self.assertEqual(self.client.post("/api/feedback", params=query).status_code, 200)
        self.assertEqual([item["message"] for item in web_app.runner._feedback()], ["session opened"])

    def test_unmeasured_models_are_not_compared(self):
        measured = {"precision": 0.5, "recall": 0.5, "false_positive_rate": 0.1}
        web_app.model_registry.register("a", measured)
        web_app.model_registry.register("b", {**measured, "precision": None, "recall": None})
        self.assertEqual(self.client.get("/api/model/compare").json()["count"], 0)
        web_app.model_registry.register("c", {**measured, "recall": 0.9})
        self.assertEqual(self.client.get("/api/model/compare").json()["winner"], "c")

    def test_rejected_addresses(self):
        for ip in ("abc", "127.0.0.1", "0.0.0.0", "::1"):
            self.assertEqual(self.client.post(f"/api/bans/{ip}").status_code, 400, ip)

    def test_cross_origin_write_is_rejected(self):
        for origin in ("http://evil.example", "null"):
            self.assertEqual(self.client.post("/api/bans/1.2.3.4", headers={"Origin": origin}).status_code, 403)
        response = self.client.post("/api/bans/1.2.3.4", headers={"Origin": "http://127.0.0.1"})
        self.assertEqual(response.status_code, 200)

    def test_unknown_host_is_rejected(self):
        self.assertEqual(self.client.get("/api/status", headers={"Host": "evil.example"}).status_code, 400)

    def test_login_session_and_logout(self):
        self.client.cookies.clear()
        self.assertEqual(
            self.client.get("/", follow_redirects=False).headers["location"],
            "/login",
        )
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/api/status").status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/auth/login",
                json={"username": "operator", "password": "wrong-password"},
            ).status_code,
            401,
        )

        response = self.client.post(
            "/api/auth/login",
            json={"username": "OPERATOR", "password": "test-password-long-enough"},
        )
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"].lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("content-security-policy", response.headers)
        self.assertEqual(self.client.get("/").status_code, 200)

        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        self.assertEqual(self.client.get("/", follow_redirects=False).status_code, 303)

    def test_second_analysis_is_rejected(self):
        self.assertTrue(web_app.runner.try_start())
        try:
            self.assertEqual(self.client.post("/api/analyze").status_code, 409)
        finally:
            web_app.runner._lock.release()


class BanStoreTests(TemporaryDirectoryTest):
    def test_persists(self):
        path = self.directory / "bans.json"
        BanStore(path).add("1.2.3.4", "neden")
        self.assertEqual([item["ip"] for item in BanStore(path).list()], ["1.2.3.4"])

    def test_damaged_file_is_backed_up(self):
        for index, content in enumerate(('{"yarım', "[1]", '{"1.1.1.1": {"ip": "1.1.1.1"}}')):
            path = self.directory / f"bans{index}.json"
            path.write_text(content, encoding="utf-8")
            self.assertEqual(BanStore(path).list(), [])
            backup, = self.directory.glob(f"{path.name}.bozuk-*")
            self.assertEqual(backup.read_text(encoding="utf-8"), content)


# Olayları tarayıcıya göndermek yerine listeye yazan sahte yayıncı.
class RecordingBroker:
    def __init__(self):
        self.events = []

    def publish(self, event_type, **data):
        self.events.append((event_type, data))


class AnalysisTests(TemporaryDirectoryTest):
    def run_analysis(self, log_files):
        broker = RecordingBroker()
        runner = AnalysisRunner(log_files, broker, self.directory / "model.npz")
        self.assertTrue(runner.try_start())
        runner.run()
        self.assertFalse(runner.status()["running"])
        return runner.status(), [event_type for event_type, _ in broker.events]

    def test_invalid_date_does_not_stop_analysis(self):
        path = self.directory / "ssh.log"
        good = "".join(f"Dec 10 10:00:0{i} h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n" for i in range(6))
        path.write_text(good + "Feb 31 10:00:00 h sshd[1]: x\n", encoding="utf-8")
        status, events = self.run_analysis({"SSH": ("ssh", path)})
        result = status["sources"]["SSH"]
        self.assertEqual((result["parsed"], result["unmatched"]), (6, 1))
        self.assertEqual(result["security_report"][0]["type"], "BRUTE_FORCE")
        self.assertEqual(events[-1], "analysis_complete")

    def test_security_report_shows_top_five_minute_brute_force_intervals(self):
        logs = [
            {
                "event": event,
                "service": "ssh",
                "ip": "1.2.3.4",
                "remote_host": None,
                "timestamp": timestamp,
                "repeat": repeat,
                "username": f"user-{timestamp.minute}",
                "level": "WARNING",
                "message": "Failed password",
            }
            for timestamp, repeat, event in (
                (datetime(2026, 1, 1, 10, 2), 5, "authentication_failure"),
                (datetime(2026, 1, 1, 10, 7), 10, "failed_login"),
                (datetime(2026, 1, 1, 10, 12), 15, "failed_login"),
                (datetime(2026, 1, 1, 10, 17), 20, "failed_login"),
                (datetime(2026, 1, 1, 10, 22), 25, "failed_login"),
                (datetime(2026, 1, 1, 10, 27), 7, "failed_login"),
                (datetime(2026, 1, 1, 10, 57), 200, "failed_login"),
            )
        ]
        detector = Detector()
        for log in logs:
            detector.analyze(log)
        report, = build_security_report("SSH", logs, detector)

        self.assertEqual(report["count"], 282)
        self.assertEqual(report["severity"], "critical")
        self.assertEqual(len(report["activities"]), 7)
        self.assertEqual(report["activities"][0], {
            "timestamp": "2026-01-01 10:02:00",
            "username": "user-2",
            "attempts": 5,
            "message": "Failed password",
        })
        self.assertEqual(report["attempts_by_interval"], [
            {"interval": "2026-01-01 10:55 - 10:59", "count": 200},
            {"interval": "2026-01-01 10:20 - 10:24", "count": 25},
            {"interval": "2026-01-01 10:15 - 10:19", "count": 20},
            {"interval": "2026-01-01 10:10 - 10:14", "count": 15},
            {"interval": "2026-01-01 10:05 - 10:09", "count": 10},
        ])

    def test_risk_score_controls_severity_instead_of_warning_level(self):
        log = {
            "event": "http_exploit_attempt",
            "service": "apache",
            "ip": "198.51.100.10",
            "remote_host": None,
            "timestamp": datetime(2026, 1, 1, 10, 0),
            "repeat": 30,
            "username": None,
            "level": "WARNING",
            "message": "HTTP unauthorized",
        }
        detector = Detector()
        detector.analyze(log)
        report = build_security_report("Apache", [log], detector)
        report = next(item for item in report if item["type"] == "http_exploit_attempt")

        self.assertEqual(report["risk_score"], 67)
        self.assertEqual(report["severity"], "high")

    def test_additional_rule_alerts_are_in_security_report(self):
        logs = [
            {
                "event": "http_unauthorized",
                "service": "apache",
                "ip": "198.51.100.10",
                "remote_host": None,
                "timestamp": datetime(2026, 1, 1, 10, 0, second),
                "repeat": 1,
                "level": "WARNING",
                "message": "GET /private 401",
            }
            for second in range(10)
        ]
        detector = Detector()
        for log in logs:
            detector.analyze(log)

        report = build_security_report("Apache", logs, detector)
        self.assertIn("credential_attack", {item["type"] for item in report})

    def _ssh_report(self, *messages):
        detector = Detector()
        logs = [parse_line("ssh", f"Dec 10 10:00:{second:02} h sshd[1]: {message}")
                for second, message in enumerate(messages)]
        for log in logs:
            detector.analyze(log)
        return build_security_report("OpenSSH", logs, detector)

    def test_mistyped_password_is_not_reported_and_pam_line_is_not_duplicated(self):
        failed = "Failed password for bob from 1.2.3.4 port 22 ssh2"
        pam = "pam_unix(sshd:auth): authentication failure; logname= rhost=1.2.3.4  user=bob"
        self.assertEqual(self._ssh_report(pam, failed), [])
        self.assertEqual([item["type"] for item in self._ssh_report(*[pam, failed] * 3)], ["failed_login"])
        self.assertEqual([item["type"] for item in self._ssh_report(*[pam, failed] * 5)], ["BRUTE_FORCE"])
        self.assertEqual([item["type"] for item in self._ssh_report(*[pam] * 3)], ["pam_authentication_failures"])

    def test_every_public_brute_force_ip_is_recommended(self):
        status, _ = self.run_analysis({title: LOG_FILES[title] for title in ("OpenSSH", "Linux")})
        for result in status["sources"].values():
            attackers = {item["ip"] for item in result["security_report"] if item["type"] == "BRUTE_FORCE" and item["ip"]}
            confirmed = {item["ip"] for item in result["ban_recommendations"] if item["confirmed"]}
            self.assertTrue(attackers)
            self.assertEqual(attackers, confirmed)

    def test_missing_source_does_not_stop_others(self):
        status, events = self.run_analysis({"Yok": ("ssh", self.directory / "yok.log"), "Apache": LOG_FILES["Apache"]})
        self.assertEqual((list(status["errors"]), list(status["sources"])), (["Yok"], ["Apache"]))
        self.assertEqual(events[-1], "analysis_complete")

    def test_fatal_error_is_published(self):
        status, events = self.run_analysis({"Yok": ("ssh", self.directory / "yok.log")})
        self.assertTrue(status["analysis_error"])
        self.assertEqual(events[-1], "analysis_error")


class WorkerTests(TemporaryDirectoryTest):
    def run_with(self, runner_class, log_files):
        broker = RecordingBroker()
        runner = runner_class(log_files, broker)
        self.assertTrue(runner.try_start())
        runner.run()
        return runner.status(), broker.events

    def test_worker_gives_same_results_and_events_as_in_process_analysis(self):
        log_files = {"Apache": LOG_FILES["Apache"], "Yok": ("ssh", self.directory / "yok.log")}
        expected_status, expected_events = self.run_with(AnalysisRunner, log_files)
        status, events = self.run_with(WorkerAnalysisRunner, log_files)
        # JSON'a çevirip karşılaştırmak demet/liste farkını yok sayar.
        self.assertEqual(status, json.loads(json.dumps(expected_status)))
        self.assertEqual(json.loads(json.dumps(events)), json.loads(json.dumps(expected_events)))

    def test_worker_reuses_saved_model_until_retrain(self):
        path = self.directory / "model.npz"
        runner = WorkerAnalysisRunner({"Apache": LOG_FILES["Apache"]}, RecordingBroker(), path)

        def analyze(**options):
            self.assertTrue(runner.try_start())
            runner.run(**options)
            self.assertIsNone(runner.status()["analysis_error"])
            return path.stat().st_mtime_ns, runner.status()["sources"]

        first, results = analyze()
        self.assertEqual(analyze(), (first, results))
        retrained, retrained_results = analyze(retrain=True)
        self.assertGreater(retrained, first)
        self.assertEqual(retrained_results, results)

    def test_feedback_changes_ban_recommendations_but_not_rule_findings(self):
        # Olağan girişlerin arasında, genel IP'den gelen tek bir şüpheli satır.
        path = self.directory / "ssh.log"
        lines = [f"Dec 10 10:{i // 60:02}:{i % 60:02} h sshd[1]: Accepted publickey for bob from 10.0.0.5 port 22 ssh2"
                 for i in range(300)]
        lines.append("Dec 10 10:06:00 h sshd[1]: Invalid user oracle from 8.8.8.8")
        path.write_text("\n".join(lines), encoding="utf-8")
        log_files = {"SSH": ("ssh", path)}
        plain = AnalysisRunner(log_files, RecordingBroker())
        plain.try_start()
        plain.run()
        before = plain.status()["sources"]["SSH"]
        self.assertEqual([item["ip"] for item in before["ban_recommendations"]], ["8.8.8.8"])

        feedback = [
            {"label": "expected", "log_type": "ssh", "message": "Invalid user oracle from 8.8.8.8"},
            {"label": "unexpected", "log_type": "ssh", "message": "Failed password for root from 1.2.3.4 port 22 ssh2"},
        ]
        runner = WorkerAnalysisRunner(log_files, RecordingBroker(), feedback=lambda: feedback)
        runner.try_start()
        runner.run()
        after = runner.status()["sources"]["SSH"]
        self.assertEqual(after["ban_recommendations"], [])
        self.assertTrue(any("feedback" in item for item in after["security_report"]))
        without_opinion = [
            {key: value for key, value in item.items() if key != "feedback"} for item in after["security_report"]
        ]
        self.assertEqual(without_opinion, before["security_report"])

    def test_worker_reports_fatal_error_and_can_run_again(self):
        runner = WorkerAnalysisRunner({"Yok": ("ssh", self.directory / "yok.log")}, RecordingBroker())
        for _ in range(2):
            self.assertTrue(runner.try_start())
            runner.run()
            self.assertTrue(runner.status()["analysis_error"])
            self.assertFalse(runner.status()["running"])

    def test_crashed_worker_is_reported(self):
        with mock.patch("web.worker.sys.executable", "/usr/bin/false"):
            status, events = self.run_with(WorkerAnalysisRunner, {})
        self.assertTrue(status["analysis_error"])
        self.assertEqual(events[-1][0], "analysis_error")

    def test_quality_and_feedback_jobs(self):
        self.assertGreater(data_quality({"Apache": LOG_FILES["Apache"]})["quality"]["total"], 0)
        items = [
            {"label": label, "log_type": "ssh", "message": message}
            for label, message in (("expected", "session opened"), ("unexpected", "failed password"))
        ]
        metrics = train_feedback(items)["ssh"]
        self.assertEqual((metrics["samples"], metrics["precision"]), (2, None))
        self.assertEqual(train_feedback([]), {})

    def test_server_does_not_load_ml_libraries(self):
        code = "import sys, web.app; sys.exit(any(name in sys.modules for name in ('sklearn', 'scipy', 'numpy')))"
        self.assertEqual(subprocess.run([sys.executable, "-c", code], cwd=config.BASE_DIR).returncode, 0)


class EventBrokerTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_client_receives_every_event(self):
        broker = EventBroker()
        streams = [broker.stream(), broker.stream()]
        for stream in streams:
            await anext(stream)
        await asyncio.to_thread(broker.publish, "bir")
        broker.publish("iki")
        for stream in streams:
            received = [json.loads((await anext(stream)).removeprefix("data: "))["type"] for _ in range(2)]
            self.assertEqual(received, ["bir", "iki"])
            await stream.aclose()
        self.assertEqual(broker._subscribers, set())

    async def test_slow_client_is_resynced(self):
        with mock.patch("web.events.SUBSCRIBER_QUEUE_SIZE", 2):
            broker = EventBroker()
            stream = broker.stream()
            await anext(stream)
            for _ in range(3):
                broker.publish("olay")
            await asyncio.sleep(0)
            self.assertIn("resync", await anext(stream))
            await stream.aclose()

    async def test_close_ends_all_streams_without_cancelling_request(self):
        broker = EventBroker()
        stream = broker.stream()
        self.assertEqual(await anext(stream), ": connected\n\n")

        broker.close()

        with self.assertRaises(StopAsyncIteration):
            await anext(stream)
        self.assertEqual(broker._subscribers, set())


if __name__ == "__main__":
    unittest.main()
