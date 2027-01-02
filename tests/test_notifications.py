import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from web.notifications import AlertWebhook, NotificationPreferences


class NotificationPreferencesTests(unittest.TestCase):
    def test_preferences_persist_and_validate_filters(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notifications.json"
            preferences = NotificationPreferences(path)
            saved = preferences.update({
                "severities": ["critical", "critical", "high"],
                "sources": ["OpenSSH", "OpenSSH"],
                "webhook_enabled": True,
            })
            self.assertEqual(saved["severities"], ["critical", "high"])
            self.assertEqual(saved["sources"], ["OpenSSH"])
            self.assertEqual(NotificationPreferences(path).get(), saved)
            with self.assertRaises(ValueError):
                preferences.update({
                    "severities": ["urgent"],
                    "sources": [],
                    "webhook_enabled": False,
                })

    def test_webhook_only_sends_matching_minimal_alert_data(self):
        with tempfile.TemporaryDirectory() as directory:
            preferences = NotificationPreferences(Path(directory) / "notifications.json")
            preferences.update({
                "severities": ["critical"],
                "sources": ["OpenSSH"],
                "webhook_enabled": True,
            })
            alert = {
                "id": "alert-1",
                "type": "BRUTE_FORCE",
                "severity": "critical",
                "source": "OpenSSH",
                "hostname": "server-1",
                "ip": "203.0.113.10",
                "timestamp": "2027-01-02T10:00:00+00:00",
                "message": "must not be sent",
            }
            other = {**alert, "severity": "low"}
            opener = mock.MagicMock()
            response = mock.MagicMock()
            response.status = 204
            opener.open.return_value.__enter__.return_value = response
            with mock.patch("web.notifications.build_opener", return_value=opener):
                webhook = AlertWebhook("https://alerts.example.test/hook", preferences)
                webhook.deliver([alert, other])

            request = opener.open.call_args.args[0]
            body = json.loads(request.data)
            self.assertEqual(len(body["alerts"]), 1)
            self.assertEqual(body["alerts"][0]["source"], "OpenSSH")
            self.assertNotIn("message", body["alerts"][0])

    def test_webhook_url_must_use_https_without_credentials(self):
        preferences = mock.Mock()
        for url in (
            "http://alerts.example.test/hook",
            "https://user:password@alerts.example.test/hook",
            "https://alerts.example.test/hook#fragment",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                AlertWebhook(url, preferences)

