import signal
import unittest
from unittest import mock

import main
import uvicorn


class TelemetryAgentLifecycleTests(unittest.TestCase):
    @mock.patch.dict("os.environ", {"SENTINEL_AUTO_START_AGENT": "0"})
    @mock.patch("main.subprocess.Popen")
    def test_can_disable_automatic_agent(self, popen):
        self.assertIsNone(main.start_telemetry_agent())
        popen.assert_not_called()

    @mock.patch("main.subprocess.Popen")
    def test_does_not_start_agent_without_api_key(self, popen):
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
        self.assertNotIn("local-test-key", command)
        self.assertEqual(popen.call_args.kwargs["cwd"], main.BASE_DIR)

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
