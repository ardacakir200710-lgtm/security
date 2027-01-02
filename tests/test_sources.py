# Panelden eklenen log kaynaklarının doğrulama, API ve veritabanı geçiş testleri.
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import web.app as web_app
from tests.live_data import apache_lines, ingest, record, ssh_lines
from web.auth import AuthStore
from web.live_logs import load_live_logs
from web.ops import AuditStore
from web.sources import LogSourceStore, SourceError
from web.telemetry import TelemetryStore

ACCESS = '192.0.2.1 - - [30/Dec/2026:12:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "x"'


class SourceTestCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # macOS'ta /var bir sembolik bağlantıdır; saklanan yol çözülmüş hâlidir.
        self.directory = Path(directory.name).resolve()
        self.log = self.directory / "access.log"
        self.log.write_text(ACCESS + "\n", encoding="utf-8")
        self.builtin = {"OpenSSH": ("ssh", self.directory / "builtin.log"), "journald": ("journal", None)}
        self.sources = LogSourceStore(self.directory / "sources.json", self.builtin)


class SourceStoreTests(SourceTestCase):
    def test_source_is_saved_and_removed(self):
        item = self.sources.create("  Web   sunucum ", "APACHE", str(self.log))
        self.assertEqual((item["title"], item["log_type"], item["path"]), ("Web sunucum", "apache", str(self.log)))
        reopened = LogSourceStore(self.sources.path, self.builtin)
        self.assertEqual(reopened.list(), [item])
        self.assertEqual(reopened.remove(item["id"]), item)
        self.assertIsNone(reopened.remove(item["id"]))

    def test_invalid_sources_are_rejected(self):
        self.sources.create("Web", "apache", str(self.log))
        other = self.directory / "other.log"
        other.touch()
        for title, log_type, path, message in (
            ("", "apache", other, "Kaynak adı"),
            ("x" * 61, "apache", other, "Kaynak adı"),
            ("Yeni", "yok", other, "Desteklenmeyen"),
            ("Yeni", "apache", "access.log", "tam olmalıdır"),
            ("Yeni", "apache", self.directory / "yok.log", "bulunamadı"),
            ("Yeni", "apache", self.directory, "normal bir dosya"),
            ("WEB", "apache", other, "adda"),
            ("openssh", "apache", other, "adda"),
            ("Yeni", "apache", self.log, "zaten izleniyor"),
            ("Yeni", "ssh", self.log, "türüne uymuyor"),
        ):
            with self.subTest(title=title, path=path), self.assertRaisesRegex(SourceError, message):
                self.sources.create(title, log_type, str(path))

    def test_sentinel_files_are_protected_even_through_links(self):
        data = self.directory / "data"
        data.mkdir()
        secret = data / ".telemetry_api_key"
        secret.write_text("gizli", encoding="utf-8")
        link = self.directory / "link.log"
        link.symlink_to(secret)
        with mock.patch("web.sources.DATA_DIR", data):
            for path in (secret, link):
                with self.assertRaisesRegex(SourceError, "kendi veri dosyaları"):
                    self.sources.create("Gizli", "apache", str(path))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO desteklenmiyor")
    def test_fifo_is_rejected_without_blocking(self):
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(SourceError, "normal bir dosya"):
            self.sources.create("Fifo", "apache", str(fifo))


class SourceApiTests(SourceTestCase):
    def setUp(self):
        super().setUp()
        self.store = TelemetryStore()
        auth_store = AuthStore(self.directory / "auth.sqlite3", self.directory / ".auth-secret")
        auth_store.add_user("operator", "test-password-long-enough")
        self.addCleanup(self.store.close)
        self.addCleanup(auth_store.close)
        for patcher in (
            mock.patch.object(web_app, "telemetry_store", self.store),
            mock.patch.object(web_app, "source_store", self.sources),
            mock.patch.object(web_app, "builtin_sources", self.builtin),
            mock.patch.object(web_app, "audit_store", AuditStore(self.directory / "audit.json")),
            mock.patch.object(web_app, "TELEMETRY_API_KEY", "test-key"),
            mock.patch.object(web_app.app.state, "auth_store", auth_store),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1")
        self.body = {"title": "Web", "log_type": "apache", "path": str(self.log)}

    def login(self):
        response = self.client.post(
            "/api/auth/login", json={"username": "operator", "password": "test-password-long-enough"})
        self.assertEqual(response.status_code, 200, response.text)

    def cards(self):
        return {item["title"]: item for item in self.client.get("/api/sources").json()["items"]}

    def test_sources_require_login(self):
        self.assertEqual(self.client.get("/api/sources").status_code, 401)
        self.assertEqual(self.client.post("/api/sources", json=self.body).status_code, 401)

    def test_added_source_appears_with_live_counts_until_removed(self):
        self.login()
        created = self.client.post("/api/sources", json=self.body)
        self.assertEqual(created.status_code, 201, created.text)
        self.assertEqual(self.client.post("/api/sources", json=self.body).status_code, 400)
        self.assertEqual((self.cards()["Web"]["event_count"], self.cards()["Web"]["custom"]), (0, True))

        response = self.client.post(
            "/api/telemetry/ingest", headers={"X-API-Key": "test-key"},
            json=[record("apache", ACCESS, source="Web"), record("apache", "tanınmayan satır", source="Web"),
                  record("apache", "renkli \x1b[31m satır", source="Web"), record("ssh", ssh_lines(1)[0])],
        )
        # Tanınmayan satırlar aynı gruptaki geçerli kayıtları düşürmez.
        self.assertEqual(response.status_code, 202, response.text)
        cards = self.cards()
        self.assertEqual((cards["Web"]["event_count"], cards["Web"]["unmatched_count"]), (1, 2))
        self.assertEqual(cards["OpenSSH"]["event_count"], 1)
        events = self.client.get("/api/telemetry/events?event_type=log_line").json()["items"]
        self.assertEqual({item["source"] for item in events}, {"Web", "OpenSSH"})

        source_id = created.json()["item"]["id"]
        self.assertEqual(self.client.delete(f"/api/sources/{source_id}").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/sources/{source_id}").status_code, 404)
        self.assertNotIn("Web", self.cards())
        self.assertEqual(
            [item["action"] for item in self.client.get("/api/audit").json()["items"]],
            ["source_delete", "source_create"])

    def test_external_agent_source_is_listed(self):
        self.login()
        ingest(self.store, "windows", ["2026-12-30 12:00:00, Info  CBS  x"])
        self.assertEqual((self.cards()["Windows"]["event_count"], self.cards()["Windows"]["custom"]), (1, False))


class LiveLogTests(SourceTestCase):
    def test_same_log_type_from_two_sources_stays_separate(self):
        failed = "Dec 30 12:00:00 host sshd[1]: Failed password for bob from 8.8.8.8 port 22 ssh2"
        path = self.directory / "telemetry.sqlite3"
        store = TelemetryStore(path)
        self.addCleanup(store.close)
        ingest(store, "ssh", [failed] * 5)
        ingest(store, "ssh", [failed] * 3, source="Uzak SSH")
        self.assertEqual({item["source"]: item["count"] for item in store.findings()["items"]},
                         {"OpenSSH": 5, "Uzak SSH": 3})
        self.assertEqual({title: len(logs) for title, logs in load_live_logs(path).items()},
                         {"OpenSSH": 5, "Uzak SSH": 3})
        self.assertEqual(list(load_live_logs(path, ["Uzak SSH", "Boş"])), ["Uzak SSH", "Boş"])

    def test_rows_are_ordered_and_limited_to_newest(self):
        path = self.directory / "telemetry.sqlite3"
        store = TelemetryStore(path)
        self.addCleanup(store.close)
        ingest(store, "apache", apache_lines(30))
        with mock.patch("web.live_logs.MAX_ROWS_PER_SOURCE", 5), mock.patch("web.live_logs.PAGE_ROWS", 4):
            logs = load_live_logs(path)["Apache"]
        self.assertEqual(len(logs), 5)
        self.assertEqual(logs[-1]["event"], "forbidden_access")
        self.assertEqual(logs, sorted(logs, key=lambda log: log["timestamp"]))

    def test_missing_database_is_empty(self):
        self.assertEqual(load_live_logs(self.directory / "yok.sqlite3"), {})

    def test_database_without_source_names_is_migrated_once(self):
        path = self.directory / "telemetry.sqlite3"
        failed = "Dec 30 12:00:00 host sshd[1]: Failed password for bob from 8.8.8.8 port 22 ssh2"
        store = TelemetryStore(path)
        ingest(store, "ssh", [failed] * 5)
        store.close()
        # Önceki sürümün biçimi: kaynak adı yok, bulgu anahtarında log türü var.
        with closing(sqlite3.connect(path)) as database, database:
            key, = database.execute("SELECT finding_key FROM telemetry_findings").fetchone()
            old = json.loads(key)
            old[1] = "ssh"
            database.execute("UPDATE telemetry_findings SET finding_key = ?", (json.dumps(old),))
            database.execute("UPDATE telemetry_events SET event_json = json_remove(event_json, '$.source')")
            database.execute("DROP TABLE telemetry_sources")
            database.execute("PRAGMA user_version = 0")
        for _ in range(2):
            store = TelemetryStore(path)
            self.assertEqual(store.source_stats()["OpenSSH"]["event_count"], 5)
            store.close()
        store = TelemetryStore(path)
        self.addCleanup(store.close)
        ingest(store, "ssh", [failed])
        finding, = store.findings()["items"]
        self.assertEqual((finding["source"], finding["count"]), ("OpenSSH", 6))
        self.assertEqual(len(load_live_logs(path)["OpenSSH"]), 6)


if __name__ == "__main__":
    unittest.main()
