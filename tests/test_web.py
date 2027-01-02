# API, ban listesi, analiz akışı ve canlı olay yayınının testleri.
import asyncio
import json
import logging
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import config
import web.app as web_app
from tests.live_data import apache_lines, build_database, busy_address_lines, ssh_lines
from web.analysis import AnalysisRunner
from web.auth import AuthStore
from web.bans import BanStore
from web.events import EventBroker
from web.incidents import IncidentStore
from web.notifications import AlertWebhook, NotificationPreferences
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
            ("notification_preferences", NotificationPreferences(self.directory / "notifications.json")),
            ("feedback_store", FeedbackStore(self.directory / "feedback.json")),
            ("model_registry", ModelRegistry(self.directory / "registry.json")),
        ):
            store_patcher = mock.patch.object(web_app, name, store)
            store_patcher.start()
            self.addCleanup(store_patcher.stop)
        webhook_patcher = mock.patch.object(
            web_app, "alert_webhook",
            AlertWebhook("", web_app.notification_preferences),
        )
        webhook_patcher.start()
        self.addCleanup(webhook_patcher.stop)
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

    def test_incident_workflow_persists_assignment_status_notes_evidence_and_history(self):
        created = self.client.post(
            "/api/incidents",
            params={"title": "Credential attack", "address": "203.0.113.10"},
        )
        self.assertEqual(created.status_code, 201, created.text)
        incident_id = created.json()["item"]["id"]
        assigned = self.client.patch(
            f"/api/incidents/{incident_id}",
            params={"assignee": "operator"},
        )
        self.assertEqual(assigned.status_code, 200, assigned.text)
        response = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={
                "status": "investigating",
                "note": "Kaynak incelendi",
                "evidence": "https://example.test/event/42",
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        item = response.json()["item"]
        self.assertEqual((item["status"], item["assignee"]), ("investigating", "operator"))
        self.assertEqual(item["notes"][0]["text"], "Kaynak incelendi")
        self.assertEqual(item["evidence"][0]["text"], "https://example.test/event/42")
        self.assertEqual(
            [entry["action"] for entry in item["history"]],
            ["created", "updated", "updated"],
        )
        persisted = self.client.get("/api/incidents").json()["items"][0]
        self.assertEqual(persisted, item)

    def test_incident_update_rejects_invalid_status_and_bounds_evidence(self):
        created = self.client.post("/api/incidents", params={"title": "Test"}).json()["item"]
        incident_id = created["id"]
        self.assertEqual(
            self.client.patch(f"/api/incidents/{incident_id}", params={"status": "unknown"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/incidents/{incident_id}",
                json={"evidence": "x" * 2001},
            ).status_code,
            422,
        )

    def test_notification_preferences_are_persisted_and_webhook_requires_server_config(self):
        response = self.client.put(
            "/api/notifications/settings",
            json={
                "severities": ["critical"],
                "sources": ["OpenSSH"],
                "webhook_enabled": True,
            },
        )
        self.assertEqual(response.status_code, 400)
        response = self.client.put(
            "/api/notifications/settings",
            json={
                "severities": ["critical"],
                "sources": ["OpenSSH"],
                "webhook_enabled": False,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        settings = self.client.get("/api/notifications/settings").json()
        self.assertEqual(settings["severities"], ["critical"])
        self.assertEqual(settings["sources"], ["OpenSSH"])
        self.assertFalse(settings["webhook_configured"])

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
    def setUp(self):
        super().setUp()
        self.database = self.directory / "telemetry.sqlite3"

    def run_with(self, runner_class, database=None, model_path=None, **options):
        broker = RecordingBroker()
        runner = runner_class(database or self.database, broker, model_path, **options)
        self.assertTrue(runner.try_start())
        runner.run()
        self.assertFalse(runner.status()["running"])
        return runner.status(), broker.events

    def test_ml_suggests_only_for_sources_with_enough_live_data(self):
        build_database(self.database, {
            "Web": ("apache", apache_lines()),
            "SSH": ("ssh", ssh_lines()),
            "Yeni": ("ssh", ssh_lines(50)),
        })
        status, events = self.run_with(
            AnalysisRunner, model_path=self.directory / "model.npz", titles=lambda: ["Web", "SSH", "Yeni", "Sessiz"])
        self.assertIsNone(status["analysis_error"])
        self.assertEqual(events[0], ("analysis_start", {"total": 4}))
        self.assertEqual(events[-1][0], "analysis_complete")
        web = status["sources"]["Web"]
        self.assertTrue(web["training"]["ready"])
        # Nadir satır anomali olarak gösterilir ama tek başına ban nedeni olmaz.
        self.assertEqual(web["ml_anomalies"][0]["ip"], "222.166.160.184")
        self.assertEqual(web["ban_recommendations"], [])
        ssh = status["sources"]["SSH"]
        self.assertIn("8.8.8.8", [item["ip"] for item in ssh["ml_anomalies"]])
        self.assertEqual(ssh["ban_recommendations"], [])
        for title, rows in (("Yeni", 51), ("Sessiz", 0)):
            result = status["sources"][title]
            self.assertEqual((result["training"]["ready"], result["training"]["rows"]), (False, rows))
            self.assertEqual((result["ml_anomalies"], result["ban_recommendations"]), ([], []))

    def test_no_live_data_is_not_an_error(self):
        status, events = self.run_with(AnalysisRunner)
        self.assertEqual((status["sources"], status["analysis_error"]), ({}, None))
        self.assertEqual(events[-1][0], "analysis_complete")

    def test_failing_source_does_not_stop_others(self):
        build_database(self.database, {"Web": ("apache", apache_lines()), "SSH": ("ssh", ssh_lines())})
        original = AnalysisRunner._analyze_source

        def analyze(title, logs, model):
            if title == "Web":
                raise RuntimeError("bozuk")
            return original(title, logs, model)

        with mock.patch.object(AnalysisRunner, "_analyze_source", staticmethod(analyze)):
            status, events = self.run_with(AnalysisRunner)
        self.assertEqual((status["errors"], list(status["sources"])), ({"Web": "bozuk"}, ["SSH"]))
        self.assertEqual(events[-1][0], "analysis_complete")

    def test_worker_gives_same_results_and_events_as_in_process_analysis(self):
        findings = build_database(self.database, {"Web": ("apache", apache_lines())})
        options = {"titles": lambda: ["Web"], "findings": lambda: findings}
        expected = self.run_with(AnalysisRunner, **options)
        actual = self.run_with(WorkerAnalysisRunner, **options)
        # JSON'a çevirip karşılaştırmak demet/liste farkını yok sayar.
        self.assertEqual(json.loads(json.dumps(actual)), json.loads(json.dumps(expected)))

    def test_worker_reuses_saved_model_until_retrain(self):
        build_database(self.database, {"Web": ("apache", apache_lines())})
        path = self.directory / "model.npz"
        runner = WorkerAnalysisRunner(self.database, RecordingBroker(), path)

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

    def test_feedback_changes_ml_recommendations_and_comments_on_findings(self):
        findings = build_database(self.database, {"SSH": ("ssh", busy_address_lines())})
        before, _ = self.run_with(AnalysisRunner)
        recommendation, = before["sources"]["SSH"]["ban_recommendations"]
        self.assertEqual((recommendation["ip"], recommendation["confirmed"]), ("8.8.8.8", False))

        feedback = [
            {"label": "expected", "log_type": "ssh", "message": "Failed password for user1 from 8.8.8.8 port 22 ssh2"},
            {"label": "unexpected", "log_type": "ssh", "message": "Invalid user oracle from 1.2.3.4"},
        ]
        after, _ = self.run_with(
            WorkerAnalysisRunner, feedback=lambda: feedback, findings=lambda: findings)
        self.assertEqual(after["sources"]["SSH"]["ban_recommendations"], [])
        self.assertTrue(after["finding_opinions"])
        self.assertFalse(any(item["feedback"]["is_unexpected"] for item in after["finding_opinions"]))

    def test_worker_reports_fatal_error_and_can_run_again(self):
        self.database.write_bytes(b"bozuk veritabani" * 100)
        runner = WorkerAnalysisRunner(self.database, RecordingBroker())
        for _ in range(2):
            self.assertTrue(runner.try_start())
            runner.run()
            self.assertTrue(runner.status()["analysis_error"])
            self.assertFalse(runner.status()["running"])

    def test_crashed_worker_is_reported(self):
        with mock.patch("web.worker.sys.executable", "/usr/bin/false"):
            status, events = self.run_with(WorkerAnalysisRunner)
        self.assertTrue(status["analysis_error"])
        self.assertEqual(events[-1][0], "analysis_error")

    def test_quality_and_feedback_jobs(self):
        build_database(self.database, {"Web": ("apache", apache_lines(200))})
        result = data_quality(self.database, ["Web"])
        self.assertEqual(result["quality"]["total"], 201)
        self.assertNotEqual(result["drift"]["status"], "insufficient_data")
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
