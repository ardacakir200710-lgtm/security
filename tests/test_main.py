import io
import os
import signal
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import main
import uvicorn
import config
from config import load_or_create_telemetry_api_key


class TelemetryApiKeyTests(unittest.TestCase):
    def test_generated_key_is_saved_reused_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "telemetry-key"
            key = load_or_create_telemetry_api_key(path)

            self.assertTrue(key)
            self.assertEqual(path.read_text(encoding="utf-8").strip(), key)
            self.assertEqual(load_or_create_telemetry_api_key(path), key)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_environment_key_overrides_file_without_creating_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "telemetry-key"

            self.assertEqual(
                load_or_create_telemetry_api_key(path, "provided-key"),
                "provided-key",
            )
            self.assertFalse(path.exists())


class TelemetryAgentLifecycleTests(unittest.TestCase):
    @mock.patch.dict("os.environ", {"SENTINEL_AUTO_START_AGENT": "0"})
    @mock.patch("main.subprocess.Popen")
    def test_can_disable_automatic_agent(self, popen):
        self.assertIsNone(main.start_telemetry_agent())
        popen.assert_not_called()

    @mock.patch("main.subprocess.Popen")
    def test_does_not_start_agent_when_key_is_empty(self, popen):
        with mock.patch("main.TELEMETRY_API_KEY", ""):
            self.assertIsNone(main.start_telemetry_agent())
        popen.assert_not_called()

    @mock.patch("main.subprocess.Popen")
    def test_starts_agent_with_local_sources_and_network_mode(self, popen):
        process = popen.return_value
        process.pid = 1234
        with mock.patch("main.TELEMETRY_API_KEY", "local-test-key"), mock.patch.dict(
            "os.environ", {"SENTINEL_AUTO_START_AGENT": "1"}, clear=False,
        ):
            started = main.start_telemetry_agent()

        self.assertIs(started, process)
        command = popen.call_args.args[0]
        self.assertIn("--network", command)
        self.assertIn("--log-tail", command)
        self.assertIn("auth=", " ".join(command))
        self.assertIn("journal=", " ".join(command))
        self.assertNotIn("local-test-key", command)
        self.assertEqual(
            popen.call_args.kwargs["env"]["SENTINEL_TELEMETRY_API_KEY"],
            "local-test-key",
        )
        self.assertEqual(popen.call_args.kwargs["cwd"], main.BASE_DIR)

    @mock.patch("main.subprocess.Popen")
    def test_starts_live_log_simulator_in_simulated_mode(self, popen):
        process = popen.return_value
        process.pid = 5678
        with tempfile.TemporaryDirectory() as directory, mock.patch(
            "main.LOG_MODE", "simulated",
        ), mock.patch("main.LIVE_LOG_DIR", Path(directory)):
            started = main.start_log_simulator()

        self.assertIs(started, process)
        self.assertIn("agent.log_simulator", popen.call_args.args[0])
        self.assertEqual(popen.call_args.args[0][-2:], ["--scenario", "mixed"])
        self.assertEqual(popen.call_args.kwargs["cwd"], main.BASE_DIR)

    @mock.patch("main.subprocess.Popen")
    def test_does_not_start_simulator_in_system_mode(self, popen):
        with mock.patch("main.LOG_MODE", "system"):
            self.assertIsNone(main.start_log_simulator())
        popen.assert_not_called()

    @mock.patch("main.subprocess.Popen")
    def test_simulator_directory_error_is_reported_without_crashing(self, popen):
        output = io.StringIO()
        with (
            mock.patch("main.LOG_MODE", "simulated"),
            mock.patch.object(
                main.LiveLogSimulator, "initialize",
                side_effect=PermissionError("permission denied"),
            ),
            redirect_stderr(output),
        ):
            self.assertIsNone(main.start_log_simulator())

        popen.assert_not_called()
        self.assertIn("permission denied", output.getvalue())

    def test_system_mode_discovers_auth_and_web_logs_without_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            auth_log = Path(directory) / "auth.log"
            access_log = Path(directory) / "access.log"
            auth_log.touch()
            access_log.touch()
            with mock.patch.dict(
                "os.environ",
                {
                    "SENTINEL_AUTH_LOG": str(auth_log),
                    "SENTINEL_APACHE_ACCESS_LOG": str(access_log),
                    "SENTINEL_NGINX_ACCESS_LOG": str(access_log),
                    "SENTINEL_SSH_LOG": str(auth_log),
                },
                clear=True,
            ):
                sources = config._system_log_files()

        self.assertEqual(
            sources,
            {
                "auth.log": ("auth", auth_log),
                "Apache access": ("apache", access_log),
            },
        )

    def test_journalctl_fallback_handles_missing_configured_auth_file(self):
        with tempfile.TemporaryDirectory() as directory:
            missing_auth_log = Path(directory) / "auth.log"
            with (
                mock.patch("config.LOG_MODE", "system"),
                mock.patch("config.JOURNALCTL_SETTING", "auto"),
                mock.patch("config.LIVE_LOG_FILES", {"auth": ("auth", missing_auth_log)}),
                mock.patch("config.platform.system", return_value="Linux"),
                mock.patch("config.shutil.which", return_value="/usr/bin/journalctl"),
            ):
                self.assertTrue(config._journalctl_enabled())

    def test_journalctl_auto_does_not_duplicate_existing_auth_file(self):
        with tempfile.TemporaryDirectory() as directory:
            auth_log = Path(directory) / "auth.log"
            auth_log.touch()
            with (
                mock.patch("config.LOG_MODE", "system"),
                mock.patch("config.JOURNALCTL_SETTING", "auto"),
                mock.patch("config.LIVE_LOG_FILES", {"auth": ("auth", auth_log)}),
                mock.patch("config.platform.system", return_value="Linux"),
                mock.patch("config.shutil.which", return_value="/usr/bin/journalctl"),
            ):
                self.assertFalse(config._journalctl_enabled())

    def test_stops_running_agent(self):
        process = mock.Mock()
        process.poll.return_value = None

        main.stop_telemetry_agent(process)

        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=5)

    def test_server_signal_closes_event_streams_before_graceful_shutdown(self):
        server = main.SentinelUvicornServer(uvicorn.Config(main.app))
        with (
            mock.patch.object(main.broker, "close") as close_broker,
            mock.patch.object(uvicorn.Server, "handle_exit") as parent_handler,
        ):
            server.handle_exit(signal.SIGINT, None)

        close_broker.assert_called_once_with()
        parent_handler.assert_called_once_with(signal.SIGINT, None)


if __name__ == "__main__":
    unittest.main()
