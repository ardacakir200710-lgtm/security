import argparse
import io
import json
import socket
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from agent.telemetry_agent import (
    IngestClient,
    LogTailer,
    MAX_REQUEST_BODY_BYTES,
    MAX_REQUEST_RECORDS,
    ManagedSources,
    collect_network_events,
    make_argument_parser,
    parse_log_file_spec,
    run,
)


class LogTailerTests(unittest.TestCase):
    def test_reads_only_new_complete_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("old line\n", encoding="utf-8")
            tailer = LogTailer("ssh", path)
            self.addCleanup(tailer.close)
            self.assertEqual(tailer.poll(), [])

            with path.open("a", encoding="utf-8") as handle:
                handle.write("new line")
            self.assertEqual(tailer.poll(), [])

            with path.open("a", encoding="utf-8") as handle:
                handle.write("\n")
            self.assertEqual(tailer.poll()[0]["line"], "new line")

    def test_poll_limits_large_backlogs_without_skipping_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("one\ntwo\nthree\n", encoding="utf-8")
            tailer = LogTailer("auth", path, from_start=True)
            self.addCleanup(tailer.close)

            self.assertEqual(
                [item["line"] for item in tailer.poll(max_lines=2)],
                ["one", "two"],
            )
            self.assertEqual(
                [item["line"] for item in tailer.poll(max_lines=2)],
                ["three"],
            )

    def test_file_disappearing_between_stat_and_open_is_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("before rotation\n", encoding="utf-8")
            tailer = LogTailer("auth", path)
            self.addCleanup(tailer.close)
            self.assertEqual(tailer.poll(), [])

            path.rename(Path(directory) / "auth.log.1")
            path.touch()

            with (
                mock.patch.object(tailer, "_open", side_effect=FileNotFoundError),
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(tailer.poll(), [])

            path.write_text("available after rotation\n", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(tailer.poll()[0]["line"], "available after rotation")

    def test_file_created_after_agent_start_is_read_once_without_warning_spam(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            tailer = LogTailer("auth", path)
            self.addCleanup(tailer.close)
            output = io.StringIO()

            with redirect_stderr(output):
                self.assertEqual(tailer.poll(), [])
                self.assertEqual(tailer.poll(), [])
                path.write_text("first log line\n", encoding="utf-8")
                records = tailer.poll()

            self.assertEqual([item["line"] for item in records], ["first log line"])
            self.assertEqual(output.getvalue().count("log dosyası bulunamadı"), 1)

    def test_reopens_rotated_log_from_its_start(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("old line\n", encoding="utf-8")
            tailer = LogTailer("ssh", path)
            self.addCleanup(tailer.close)
            self.assertEqual(tailer.poll(), [])

            path.rename(Path(directory) / "auth.log.1")
            path.write_text("after rotation\n", encoding="utf-8")
            self.assertEqual(tailer.poll()[0]["line"], "after rotation")

    def test_truncated_log_restarts_at_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text("old line\n" * 4, encoding="utf-8")
            tailer = LogTailer("ssh", path)
            self.addCleanup(tailer.close)
            self.assertEqual(tailer.poll(), [])

            path.write_text("short\n", encoding="utf-8")
            self.assertEqual(tailer.poll()[0]["line"], "short")

    def test_log_file_argument_requires_type_and_path(self):
        self.assertEqual(
            parse_log_file_spec("ssh=/var/log/auth.log"),
            ("ssh", Path("/var/log/auth.log")),
        )
        with self.assertRaises(argparse.ArgumentTypeError):
            parse_log_file_spec("not-a-spec")
        self.assertEqual(
            parse_log_file_spec("journal=/var/log/journal.log"),
            ("journal", Path("/var/log/journal.log")),
        )
        self.assertEqual(
            parse_log_file_spec("auth=/var/log/auth.log"),
            ("auth", Path("/var/log/auth.log")),
        )

    def test_ingest_retries_reuse_event_ids(self):
        response = mock.MagicMock()
        event = {"event_type": "network"}
        client = IngestClient("http://127.0.0.1:8080", "test-key")

        with (
            mock.patch(
                "agent.telemetry_agent.urllib.request.urlopen",
                side_effect=[urllib.error.URLError("timeout"), response],
            ) as urlopen,
            mock.patch("agent.telemetry_agent.time.sleep"),
        ):
            client.send([event])

        payloads = [
            json.loads(call.args[0].data)
            for call in urlopen.call_args_list
        ]
        self.assertEqual(payloads[0][0]["event_id"], payloads[1][0]["event_id"])
        self.assertNotIn("event_id", event)

    def test_ingest_splits_large_batches_before_server_body_limit(self):
        response = mock.MagicMock()
        events = [
            {"event_type": "log_line", "line": "x" * 15000}
            for _ in range(100)
        ]
        client = IngestClient("http://127.0.0.1:8080", "test-key")

        with mock.patch(
            "agent.telemetry_agent.urllib.request.urlopen",
            return_value=response,
        ) as urlopen:
            client.send(events)

        bodies = [call.args[0].data for call in urlopen.call_args_list]
        self.assertGreater(len(bodies), 1)
        self.assertTrue(all(len(body) <= MAX_REQUEST_BODY_BYTES for body in bodies))
        record_counts = [len(json.loads(body)) for body in bodies]
        self.assertTrue(all(count <= MAX_REQUEST_RECORDS for count in record_counts))
        self.assertEqual(sum(record_counts), len(events))

    def test_ingest_auth_uses_api_key_without_basic_password(self):
        response = mock.MagicMock()
        event = {"event_type": "heartbeat", "timestamp": "2027-01-02T00:00:00+00:00"}
        client = IngestClient("http://127.0.0.1:8080", "test-key")
        with mock.patch(
            "agent.telemetry_agent.urllib.request.urlopen",
            return_value=response,
        ) as urlopen:
            client.send([event])

        headers = {
            key.lower(): value
            for key, value in urlopen.call_args.args[0].headers.items()
        }
        self.assertEqual(headers["x-api-key"], "test-key")
        self.assertNotIn("authorization", headers)

    def test_idle_agent_sends_heartbeat_without_waiting_for_full_batch(self):
        args = argparse.Namespace(
            api_key="test-key",
            api_url="http://127.0.0.1:8080",
            agent_id=None,
            simulate=False,
            log_tail=False,
            log_file=[],
            network=True,
            batch_size=25,
            network_interval=5,
            heartbeat_interval=20,
            once=False,
        )
        with (
            mock.patch("agent.telemetry_agent.IngestClient.send") as send,
            mock.patch("agent.telemetry_agent.collect_network_events", return_value=([], {})),
            mock.patch("agent.telemetry_agent.time.monotonic", return_value=0),
            mock.patch("agent.telemetry_agent.time.sleep", side_effect=KeyboardInterrupt),
        ):
            run(args)

        self.assertEqual(send.call_count, 1)
        self.assertEqual(send.call_args.args[0][0]["event_type"], "heartbeat")

    def test_missing_psutil_does_not_prevent_heartbeat(self):
        args = argparse.Namespace(
            api_key="test-key",
            api_url="http://127.0.0.1:8080",
            agent_id=None,
            simulate=False,
            log_tail=False,
            log_file=[],
            network=True,
            batch_size=25,
            network_interval=5,
            heartbeat_interval=20,
            once=False,
        )
        with (
            mock.patch("agent.telemetry_agent.psutil", None),
            mock.patch("agent.telemetry_agent.IngestClient.send") as send,
            mock.patch("agent.telemetry_agent.collect_network_events") as collect,
            mock.patch("agent.telemetry_agent.time.monotonic", return_value=0),
            mock.patch("agent.telemetry_agent.time.sleep", side_effect=KeyboardInterrupt),
            redirect_stderr(io.StringIO()),
        ):
            run(args)

        collect.assert_not_called()
        self.assertEqual(send.call_args.args[0][0]["event_type"], "heartbeat")

    def test_journalctl_startup_failure_does_not_stop_other_telemetry(self):
        args = make_argument_parser().parse_args([
            "--api-key", "test-key", "--network", "--journalctl", "--once",
        ])
        output = io.StringIO()
        with (
            mock.patch(
                "agent.telemetry_agent.JournalctlTailer",
                side_effect=RuntimeError("permission denied"),
            ),
            mock.patch("agent.telemetry_agent.psutil", None),
            mock.patch("agent.telemetry_agent.IngestClient.send") as send,
            redirect_stderr(output),
        ):
            run(args)

        self.assertIn("permission denied", output.getvalue())
        self.assertEqual(send.call_args.args[0][0]["event_type"], "heartbeat")

    def test_non_finite_intervals_are_rejected(self):
        for value in ("nan", "inf"):
            with self.subTest(value=value):
                args = make_argument_parser().parse_args([
                    "--api-key", "test-key", "--network",
                    "--network-interval", value,
                ])
                with self.assertRaises(SystemExit):
                    run(args)

    def test_skips_inaccessible_processes_and_warns_only_once(self):
        class AccessDenied(Exception):
            pass

        class NoSuchProcess(Exception):
            pass

        class ZombieProcess(Exception):
            pass

        blocked = mock.Mock()
        blocked.info = {"pid": 101, "name": "protected"}
        blocked.net_connections.side_effect = AccessDenied()
        visible = mock.Mock()
        visible.info = {"pid": 202, "name": "visible-process"}
        visible.net_connections.return_value = [SimpleNamespace(
            laddr=("127.0.0.1", 50000),
            raddr=("203.0.113.20", 443),
            type=socket.SOCK_STREAM,
            status="ESTABLISHED",
        )]
        fake_psutil = SimpleNamespace(
            AccessDenied=AccessDenied,
            NoSuchProcess=NoSuchProcess,
            ZombieProcess=ZombieProcess,
            process_iter=lambda _attributes: iter((blocked, visible)),
        )
        previous = {}
        output = io.StringIO()
        metadata = {"agent_id": "test", "hostname": "test-host", "os": "Linux"}
        with (
            mock.patch("agent.telemetry_agent.psutil", fake_psutil),
            mock.patch("agent.telemetry_agent._NETWORK_ACCESS_WARNING_ACTIVE", False),
            redirect_stderr(output),
        ):
            events, previous = collect_network_events(metadata, previous)
            repeated_events, _ = collect_network_events(metadata, previous)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["process_name"], "visible-process")
        self.assertEqual(events[0]["pid"], 202)
        self.assertEqual(repeated_events, [])
        self.assertEqual(output.getvalue().count("Ağ görünürlüğü sınırlı"), 1)


class ManagedSourcesTests(unittest.TestCase):
    def test_sources_are_followed_and_dropped_without_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            log, listing = Path(directory) / "app.log", Path(directory) / "sources.json"
            log.write_text("eski\n", encoding="utf-8")
            managed = ManagedSources(listing)
            self.addCleanup(managed.close)
            managed.refresh()
            self.assertEqual(managed.tailers, {})

            listing.write_text(json.dumps([
                {"id": "a", "title": "Uygulama", "log_type": "ssh", "path": str(log)},
            ]), encoding="utf-8")
            managed.refresh()
            tailer = managed.tailers["a"]
            self.assertEqual(tailer.poll(), [])
            with log.open("a", encoding="utf-8") as handle:
                handle.write("yeni\n")
            item, = tailer.poll()
            self.assertEqual((item["line"], item["source"]), ("yeni", "Uygulama"))

            with redirect_stderr(io.StringIO()):
                listing.write_text("{bozuk", encoding="utf-8")
                managed.refresh()
            self.assertIs(managed.tailers["a"], tailer)

            listing.write_text("[]", encoding="utf-8")
            managed.refresh()
            self.assertEqual(managed.tailers, {})
            self.assertIsNone(tailer.handle)

    def test_log_source_argument_keeps_title(self):
        args = make_argument_parser().parse_args(["--log-source", "Apache access=apache=/a=b.log"])
        self.assertEqual(args.log_source, [("Apache access", "apache", Path("/a=b.log"))])


if __name__ == "__main__":
    unittest.main()
