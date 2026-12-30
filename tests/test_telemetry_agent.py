import argparse
import io
import socket
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from agent.telemetry_agent import (
    LogTailer,
    collect_network_events,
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

    def test_idle_agent_sends_heartbeat_without_waiting_for_full_batch(self):
        args = argparse.Namespace(
            api_key="test-key",
            api_url="http://127.0.0.1:8080",
            panel_password="",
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


if __name__ == "__main__":
    unittest.main()
